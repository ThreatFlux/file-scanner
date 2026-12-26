//! Static analysis of Debian binary packages. No files are installed, extracted
//! to disk, or executed. Format reference: <https://manpages.debian.org/deb.5>.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;

use crate::package_payload::{
    PayloadReport, PayloadScanner, MAX_PAYLOAD_BYTES, MAX_PAYLOAD_FILES, MAX_PAYLOAD_FILE_BYTES,
};
use crate::package_scan::{self, AdvisoryDataInfo, TarItem};

mod control;
pub use control::DebAdvisory;

#[cfg(test)]
mod tests;

const AR_MAGIC: &[u8] = b"!<arch>\n";
const MAX_CONTROL_STREAM: u64 = 32 << 20;
const MAX_DATA_STREAM: u64 = 1 << 30;
const MAX_FINDINGS: usize = 100;

/// Debian control metadata, declared relationships and static file findings.
#[derive(Clone, Debug, Serialize)]
pub struct DebAnalysis {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub source: Option<String>,
    pub maintainer: Option<String>,
    pub description: Option<String>,
    pub dependencies: BTreeMap<String, Vec<String>>,
    pub maintainer_scripts: Vec<String>,
    pub vulnerabilities: Vec<DebAdvisory>,
    pub advisory_data: AdvisoryDataInfo,
    /// The first path, permission and link findings.
    pub findings: Vec<String>,
    /// Findings in the package, `findings_returned` of which are listed.
    pub findings_total: usize,
    pub findings_returned: usize,
    pub findings_truncated: bool,
    pub payload: PayloadReport,
    pub risk_level: String,
    pub complete: bool,
    /// Gaps in the coverage and oddities of the package.
    pub notes: Vec<String>,
    /// How ordinary content was handled. Does not affect `complete`.
    pub information: Vec<String>,
}

fn member_header(header: &[u8]) -> Result<(&str, u64)> {
    ensure!(
        header.len() == 60 && &header[58..] == b"\x60\n",
        "Invalid ar header"
    );
    let name = std::str::from_utf8(&header[..16])?.trim_end_matches(' ');
    let name = name.strip_suffix('/').unwrap_or(name);
    let size = std::str::from_utf8(&header[48..58])?.trim_matches(' ');
    ensure!(
        !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
            && size.bytes().all(|b| b.is_ascii_digit()),
        "Invalid ar name or size"
    );
    Ok((name, size.parse().context("Invalid ar size")?))
}

/// Distinguish binary packages from other ar archives, irrespective of suffix.
pub(crate) fn is_deb(head: &[u8]) -> bool {
    head.starts_with(AR_MAGIC)
        && head
            .get(8..68)
            .is_some_and(|h| matches!(member_header(h), Ok(("debian-binary", 4))))
        && head.get(68..72) == Some(b"2.0\n")
}

/// Scan a local Debian binary package without unpacking it.
pub fn analyze_deb_package(path: &Path) -> Result<DebAnalysis> {
    let mut scan = Scan::new();
    let mut extra = 0;
    visit_members(path, |name, member| {
        if name == "debian-binary" {
            return Ok(());
        }
        if let Some(extension) = name.strip_prefix("control.tar") {
            scan.walk(member, extension, true)
                .context("Invalid Debian control archive")?;
        } else if let Some(extension) = name.strip_prefix("data.tar") {
            scan.walk(member, extension, false)
                .context("Invalid Debian data archive")?;
        } else {
            extra += 1;
        }
        Ok(())
    })?;
    if extra > 0 {
        scan.notes
            .push(format!("{extra} additional ar members were not inspected"));
    }
    scan.finish()
}

/// Outer ar listing only. The inner tar archives are left unopened.
pub(crate) fn deb_members(path: &Path) -> Result<Vec<(String, u64)>> {
    let mut members = Vec::new();
    visit_members(path, |name, member| {
        members.push((name.to_owned(), member.limit()));
        Ok(())
    })?;
    Ok(members)
}

#[derive(Default)]
struct MemberOrder {
    control_seen: bool,
    data_seen: bool,
    extra: usize,
}

impl MemberOrder {
    fn accept(&mut self, name: &str) -> Result<()> {
        if name.starts_with("control.tar") {
            ensure!(!self.control_seen, "Duplicate or misplaced control archive");
            self.control_seen = true;
        } else if name.starts_with("data.tar") {
            ensure!(
                self.control_seen && !self.data_seen,
                "Duplicate or misplaced data archive"
            );
            self.data_seen = true;
        } else {
            ensure!(
                name != "debian-binary" && (name.starts_with('_') || self.data_seen),
                "Unexpected ar member before a required Debian archive"
            );
            self.extra += 1;
            ensure!(self.extra <= 128, "Too many additional ar members");
        }
        Ok(())
    }
}

/// Validate dpkg member order and boundaries before invoking the visitor.
fn visit_members(
    path: &Path,
    mut visit: impl FnMut(&str, std::io::Take<&mut File>) -> Result<()>,
) -> Result<()> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Expected a local Debian package file");
    let mut head = [0; 72];
    file.read_exact(&mut head)
        .context("Truncated Debian header")?;
    ensure!(
        is_deb(&head),
        "Expected an ar package with debian-binary 2.0"
    );
    file.seek(SeekFrom::Start(68))?;
    visit("debian-binary", (&mut file).take(4))?;
    let mut offset = 72;
    let mut order = MemberOrder::default();
    while offset < metadata.len() {
        let mut header = [0; 60];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut header)
            .context("Truncated ar header")?;
        let (name, size) = member_header(&header)?;
        offset += 60;
        ensure!(
            size + size % 2 <= metadata.len().saturating_sub(offset),
            "Truncated ar member or padding"
        );
        order.accept(name)?;
        visit(name, (&mut file).take(size))?;
        offset += size + size % 2;
    }
    ensure!(order.data_seen, "Missing mandatory Debian archive");
    Ok(())
}

fn decompress<'a>(input: impl Read + 'a, extension: &str) -> Result<Box<dyn Read + 'a>> {
    Ok(match extension {
        "" => Box::new(input),
        ".gz" => Box::new(flate2::read::MultiGzDecoder::new(input)),
        ".xz" => Box::new(lzma_rust2::XzReader::new_mem_limit(
            BufReader::new(input),
            true,
            128 * 1024,
        )),
        ".zst" => {
            let mut decoder = zstd::stream::read::Decoder::new(input)?;
            decoder.window_log_max(27)?;
            Box::new(decoder)
        }
        _ => bail!("Unsupported Debian member compression (expected plain tar, gzip, xz or zstd)"),
    })
}

/// Names seen in one tar member.
#[derive(Default)]
struct Names {
    seen: HashSet<String>,
    links: HashSet<String>,
    /// Length of the longest link, which bounds the prefixes to look up.
    longest_link: usize,
}

impl Names {
    /// Whether an earlier symbolic link is a parent of this path. Extracting
    /// the entry writes behind the link, not at the path it is listed under.
    fn below_link(&self, path: &str) -> bool {
        path.match_indices('/')
            .map(|(at, _)| at)
            .take_while(|&at| at <= self.longest_link)
            .any(|at| self.links.contains(&path[..at]))
    }
}

struct Scan {
    scanner: PayloadScanner,
    control: Option<String>,
    scripts: Vec<String>,
    findings: Vec<String>,
    findings_total: usize,
    notes: Vec<String>,
    files: usize,
    bytes: usize,
    links: usize,
}

impl Scan {
    fn new() -> Self {
        Self {
            scanner: PayloadScanner::new(),
            control: None,
            scripts: Vec::new(),
            findings: Vec::new(),
            findings_total: 0,
            notes: Vec::new(),
            files: 0,
            bytes: 0,
            links: 0,
        }
    }

    fn walk(&mut self, member: impl Read, extension: &str, control: bool) -> Result<()> {
        let budget = if control {
            MAX_CONTROL_STREAM
        } else {
            MAX_DATA_STREAM
        };
        let mut stream = decompress(member, extension)?.take(budget + 1);
        let mut names = Names::default();
        let mut name_bytes = 0;
        let walk = package_scan::walk_tar_entries(&mut stream, || false, &mut |item| {
            name_bytes += item.path.len();
            ensure!(
                item.ordinal < package_scan::MAX_LISTED_ENTRIES && name_bytes <= 8 << 20,
                "Debian archive exceeds the entry or path budget"
            );
            if control && item.after_end {
                // Never installed: it must not replace or repeat the metadata.
                self.scanner
                    .skip(&item.path, "control entry after the end of the archive");
            } else {
                self.visit(item, control, &mut names)?;
            }
            Ok(true)
        })?;
        ensure!(
            !walk.cut && stream.limit() > 0,
            "Debian archive exceeds the decompression or extension budget"
        );
        for gap in walk.gaps() {
            let root = if control { "control" } else { "data" };
            self.notes.push(format!("{root} archive: {gap}"));
        }
        let size = budget + 1 - stream.limit();
        ensure!(
            size >= 512 && size % 512 == 0,
            "Truncated Debian tar stream"
        );
        Ok(())
    }

    fn flag(&mut self, message: &str, path: &str) {
        self.findings_total += 1;
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(format!("{message}: {path}"));
        }
    }

    fn visit(&mut self, item: TarItem<'_>, control: bool, names: &mut Names) -> Result<()> {
        ensure!(item.path.len() <= 4096, "Oversized Debian path");
        let normalized = item
            .path
            .split('/')
            .filter(|s| !matches!(*s, "" | "."))
            .collect::<Vec<_>>()
            .join("/");
        let root = if control { "control" } else { "data" };
        let path = format!("{root}/{normalized}");
        if let Some(kind) = package_scan::unsafe_path_kind(&item.path) {
            self.flag(kind, &item.path);
        }
        if names.below_link(&normalized) {
            self.flag("Entry stored below a symbolic link", &path);
        }
        if item.kind.is_symlink() {
            names.longest_link = names.longest_link.max(normalized.len());
            names.links.insert(normalized.clone());
        }
        if !names.seen.insert(normalized.clone()) {
            self.flag("Duplicate entry", &path);
        }
        if item.kind.is_dir() {
            return self.inspect_directory(item.mode, &path);
        }
        if !control && sensitive_path(&normalized) {
            self.flag("Sensitive system path", &path);
        }
        if item.kind.is_symlink() || item.kind.is_hard_link() {
            self.inspect_link(&item, control, &normalized, &path);
        } else if item.kind.is_file() {
            self.regular_file(item, control, &normalized, &path)?;
        } else {
            self.flag("Special file", &path);
            self.scanner.skip(&path, "Special entry was not read");
        }
        Ok(())
    }

    fn inspect_directory(&mut self, mode: Option<u32>, path: &str) -> Result<()> {
        let mode = mode.context("Invalid directory mode in Debian tar")?;
        // Sticky scratch directories are expected. A sticky bit alone
        // still lets any user create new files in e.g. /usr/bin.
        let scratch = matches!(path, "data/tmp" | "data/var/tmp");
        if mode & 0o002 != 0 && !(scratch && mode & 0o1000 != 0) {
            self.flag("World-writable directory", path);
        }
        Ok(())
    }

    fn inspect_link(&mut self, item: &TarItem<'_>, control: bool, normalized: &str, path: &str) {
        self.links += 1;
        if control
            || item
                .link
                .as_deref()
                .is_none_or(|target| escapes_root(normalized, target, item.kind.is_hard_link()))
        {
            self.flag("Control link or link outside package root", path);
        }
    }

    fn regular_file(
        &mut self,
        item: TarItem<'_>,
        control: bool,
        normalized: &str,
        path: &str,
    ) -> Result<()> {
        let mode = item.mode.context("Invalid file mode in Debian tar")?;
        if mode & 0o6000 != 0 {
            self.flag("Setuid or setgid file", path);
        }
        if mode & 0o002 != 0 {
            self.flag("World-writable file", path);
        }
        if control
            && matches!(
                normalized,
                "preinst" | "postinst" | "prerm" | "postrm" | "config"
            )
        {
            ensure!(
                !self.scripts.iter().any(|script| script == normalized),
                "Duplicate Debian maintainer script"
            );
            self.scripts.push(normalized.to_owned());
        }
        let is_manifest = control && normalized == "control";
        if is_manifest {
            ensure!(self.control.is_none(), "Duplicate Debian control file");
            ensure!(
                item.size <= package_scan::MAX_MANIFEST_BYTES as u64,
                "Oversized Debian control file"
            );
        }
        self.scan_contents(item, path, is_manifest)
    }

    fn scan_contents(&mut self, item: TarItem<'_>, path: &str, is_manifest: bool) -> Result<()> {
        let scan_file = self.files < MAX_PAYLOAD_FILES
            && item.size <= MAX_PAYLOAD_FILE_BYTES as u64
            && item.size <= (MAX_PAYLOAD_BYTES - self.bytes) as u64;
        if !scan_file {
            self.scanner
                .skip(path, "Debian file exceeds a payload scanning limit");
            if !is_manifest {
                return Ok(());
            }
        }
        let mut bytes = Vec::with_capacity(item.size as usize);
        item.reader.read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == item.size,
            "Truncated Debian tar entry"
        );
        if scan_file {
            self.bytes += bytes.len();
            self.files += 1;
            self.scanner.scan(path, &bytes);
        }
        if is_manifest {
            self.control =
                Some(String::from_utf8(bytes).context("Invalid UTF-8 in Debian control")?);
        }
        Ok(())
    }

    fn finish(mut self) -> Result<DebAnalysis> {
        let manifest = control::parse(&self.control.context("Missing Debian control file")?)?;
        let vulnerabilities = manifest.advisories(&mut self.notes);
        let payload = self.scanner.finish();
        let information = information(self.links, &payload);
        let complete = self.notes.is_empty() && payload.complete;
        if !payload.complete {
            self.notes
                .push("Payload scanning was incomplete. See payload.notes for details.".into());
        }
        let risk_level = match payload.risk_level.as_str() {
            "critical" => "critical",
            "high" => "high",
            _ if !self.findings.is_empty() || !vulnerabilities.is_empty() => "high",
            "medium" => "medium",
            _ if !complete => "medium",
            _ => "low",
        };
        Ok(DebAnalysis {
            package: manifest.package,
            version: manifest.version,
            architecture: manifest.architecture,
            source: manifest.source,
            maintainer: manifest.maintainer,
            description: manifest.description,
            dependencies: manifest.dependencies,
            maintainer_scripts: self.scripts,
            vulnerabilities,
            advisory_data: control::advisory_data(),
            findings_total: self.findings_total,
            findings_returned: self.findings.len(),
            findings_truncated: self.findings_total > self.findings.len(),
            findings: self.findings,
            payload,
            risk_level: risk_level.into(),
            complete,
            notes: self.notes,
            information,
        })
    }
}

fn information(links: usize, payload: &PayloadReport) -> Vec<String> {
    let mut lines = Vec::new();
    if links > 0 {
        lines.push(format!(
            "{links} links were inspected as metadata only and never followed"
        ));
    }
    if payload.decompressed_files > 0 {
        lines.push(format!(
            "{} gzip files were decompressed in memory and their content was scanned",
            payload.decompressed_files
        ));
    }
    lines
}

fn sensitive_path(path: &str) -> bool {
    matches!(
        path,
        "etc/ld.so.preload" | "etc/shadow" | "etc/passwd" | "etc/sudoers" | "etc/crontab"
    ) || path.ends_with("/.ssh/authorized_keys")
        || [
            "etc/sudoers.d/",
            "etc/cron.",
            "etc/systemd/system/",
            "etc/profile.d/",
            "etc/ld.so.conf.d/",
        ]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

// Hard links are relative to the archive root. Symbolic links are relative
// to their parent, so ../lib/name inside usr/bin is not a root escape.
fn escapes_root(name: &str, target: &str, hard: bool) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return true;
    }
    let mut depth = if hard { 0 } else { name.matches('/').count() };
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." if depth == 0 => return true,
            ".." => depth -= 1,
            _ => depth += 1,
        }
    }
    false
}
