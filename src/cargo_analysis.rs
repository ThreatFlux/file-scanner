//! Offline Cargo package triage. No unpacking, Cargo invocation, dependency
//! resolution, macro expansion or compilation is performed.
mod advisories;
mod dependencies;
#[cfg(test)]
mod tests;

use crate::archive_analysis::capped_text;
use crate::package_payload::{PayloadReport, PayloadScanner};
use crate::package_scan::{
    self, AdvisoryDataInfo, ContainerKind, InputInfo, LoadedFile, LoadedPackage, Selector,
    SourceFinding,
};
pub use advisories::CargoAdvisory;
use anyhow::{ensure, Context, Result};
pub use dependencies::{CargoDependency, LockedPackage};
use regex::Regex;
use semver::Version;
use serde::Serialize;
use std::{collections::HashSet, path::Path, sync::LazyLock};
use toml::Value;

#[derive(Debug, Clone, Serialize)]
pub struct CargoAnalysis {
    pub name: String,
    pub version: String,
    pub build_script: Option<String>,
    pub proc_macro: bool,
    pub original_manifest: Option<OriginalManifest>,
    pub dependencies: Vec<CargoDependency>,
    pub locked_packages: Vec<LockedPackage>,
    pub advisory_data: AdvisoryDataInfo,
    pub vulnerabilities: Vec<CargoAdvisory>,
    /// The worst findings in Rust code and archive entries.
    pub source_findings: Vec<SourceFinding>,
    /// Findings in the package, `findings_returned` of which are listed.
    pub findings_total: usize,
    pub findings_returned: usize,
    pub findings_truncated: bool,
    pub payload: PayloadReport,
    pub input: InputInfo,
    pub risk_level: String,
    /// Input coverage only, independent of offline advisory coverage.
    pub complete: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OriginalManifest {
    pub name: Option<String>,
    pub version: Option<String>,
    pub build_script: Option<String>,
    pub proc_macro: bool,
}

fn manifest(path: &str) -> bool {
    path.matches('/').count() == 1
        && matches!(
            path.rsplit('/').next(),
            Some("Cargo.toml" | "Cargo.toml.orig" | "Cargo.lock")
        )
}

/// Most nested tables and arrays accepted in a manifest. Cargo's own nest
/// fewer than ten.
const MAX_TOML_DEPTH: usize = 128;
/// The parser bounds one dotted key and the brackets around it, each to 80
/// levels. Both together nest a few thousand tables, which are built and
/// dropped recursively. This stack holds the deepest it can build.
const TOML_STACK: usize = 128 << 20;

fn parse(bytes: Option<&[u8]>) -> Option<Value> {
    let text = std::str::from_utf8(bytes?).ok()?;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(TOML_STACK)
            .spawn_scoped(scope, || {
                // Do not reflect parser errors, which include untrusted package
                // text. A deep value is dropped here, never on a caller's stack.
                toml::from_str(text).ok().filter(within_depth)
            })
            .ok()?
            .join()
            .ok()?
    })
}

fn within_depth(value: &Value) -> bool {
    let mut level = vec![value];
    for _ in 0..MAX_TOML_DEPTH {
        level = level
            .into_iter()
            .flat_map(|value| -> Box<dyn Iterator<Item = &Value>> {
                match value {
                    Value::Array(items) => Box::new(items.iter()),
                    Value::Table(table) => Box::new(table.values()),
                    _ => Box::new(std::iter::empty()),
                }
            })
            .collect();
        if level.is_empty() {
            return true;
        }
    }
    false
}

fn proc_macro(value: &Value) -> bool {
    value.get("lib").is_some_and(|lib| {
        lib.get("proc-macro")
            .or_else(|| lib.get("proc_macro"))
            .and_then(Value::as_bool)
            == Some(true)
            || lib
                .get("crate-type")
                .or_else(|| lib.get("crate_type"))
                .and_then(Value::as_array)
                .is_some_and(|types| types.iter().any(|t| t.as_str() == Some("proc-macro")))
    })
}

// Resolve only against the crate's logical root, independent of the host OS.
// Preserve the original spelling on an escape so it cannot be mistaken for
// a file within the package after a later ".." or normal component.
fn target_path(raw: &str) -> String {
    let path = raw.replace('\\', "/");
    if path.starts_with('/') {
        return path;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return path;
                }
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

// Cargo can compile a library from a file without a .rs suffix. An explicit
// [lib] table without a path uses src/lib.rs. A binary-only crate needs no lib.
fn library_target(
    manifest: &Value,
    root: &str,
    loaded: &LoadedPackage,
) -> Result<Option<String>, &'static str> {
    let Some(lib) = manifest.get("lib") else {
        return Ok(None);
    };
    let raw = match lib.get("path") {
        Some(path) => path.as_str().ok_or("Invalid [lib].path in Cargo.toml.")?,
        None => "src/lib.rs",
    };
    let relative = target_path(raw);
    if relative.is_empty() || package_scan::unsafe_path_kind(&relative).is_some() {
        return Err("Declared library path is empty or outside the package.");
    }
    let path = format!("{root}/{relative}");
    if loaded.file(&path).is_none_or(|file| file.content.is_none()) {
        return Err("Declared library is missing or unreadable.");
    }
    Ok(Some(path))
}

fn script(package: &Value, default_exists: bool) -> Option<String> {
    match package.get("build") {
        Some(Value::Boolean(false)) => None,
        Some(Value::String(path)) => Some(target_path(path)),
        Some(Value::Boolean(true)) => Some("build.rs".into()),
        _ if default_exists => Some("build.rs".into()),
        _ => None,
    }
}

/// Most findings listed. The risk level is taken from all of them.
const MAX_FINDINGS: usize = 500;

struct Rule {
    category: &'static str,
    pattern: Regex,
    label: &'static str,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
        ("process-exec", r"\bCommand\s*::\s*new\s*\(", "Starts an external process"),
        ("network", r"\b(?:reqwest|ureq|TcpStream|UdpSocket)\s*::", "Network client or socket"),
        ("credential-access", r"\b(?:CARGO_REGISTRY_TOKEN|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|SSH_AUTH_SOCK)\b|\.cargo/credentials", "References a credential source"),
        ("code-loading", r"\b(?:Library\s*::\s*new|dlopen|LoadLibrary[AW]?)\s*\(", "Loads a dynamic library"),
        ("linker", r"cargo::?rustc-(?:link-arg|link-search|flags)", "Changes compiler or linker inputs"),
    ].into_iter().map(|(category, pattern, label)| Rule {
        category, pattern: Regex::new(pattern).expect("static Rust pattern"), label,
    }).collect()
});

fn rust_findings(path: &str, bytes: &[u8], compile_time: bool, findings: &mut Vec<SourceFinding>) {
    let text = String::from_utf8_lossy(bytes);
    for rule in RULES.iter() {
        // One location per rule and file. Skip leading line comments so a
        // documentation example cannot hide a later call.
        let mut comment_end = 0;
        let Some(hit) = rule.pattern.find_iter(&text).find(|hit| {
            if hit.start() < comment_end {
                return false;
            }
            let line = text[..hit.start()].rsplit('\n').next().unwrap_or("");
            if line.trim_start().starts_with("//") {
                comment_end = text[hit.start()..]
                    .find('\n')
                    .map_or(text.len(), |n| n + hit.start());
                return false;
            }
            true
        }) else {
            continue;
        };
        let severity = match (rule.category, compile_time) {
            ("credential-access" | "network", true) => "High",
            ("credential-access", _) | (_, true) => "Medium",
            _ => "Low",
        };
        findings.push(SourceFinding {
            rule: rule.label.into(),
            category: rule.category.into(),
            severity: severity.into(),
            file: capped_text(path, package_scan::MAX_REPORTED_PATH),
            line: text[..hit.start()].bytes().filter(|&b| b == b'\n').count() + 1,
            evidence: hit.as_str().chars().take(160).collect(),
            in_comment: false,
        });
    }
}

fn inspect_files(
    loaded: &LoadedPackage,
    main: &CrateManifest<'_>,
    findings: &mut Vec<SourceFinding>,
) -> PayloadReport {
    let mut scanner = PayloadScanner::new();
    for file in &loaded.files {
        let path = file.display_path();
        let Some(content) = file.content.as_deref() else {
            scanner.skip(path, "unread or superseded archive member");
            continue;
        };
        if file.partial || content.len() as u64 != file.size {
            scanner.skip(path, "partial file, no whole-file payload analysis");
        } else {
            scanner.scan(path, content);
        }
        let build_script = main.build_path.as_deref() == Some(file.path.as_str());
        if main.is_rust(file) {
            rust_findings(
                path,
                &content[..content.len().min(package_scan::MAX_FILE_BYTES)],
                build_script || main.proc_macro,
                findings,
            );
        }
    }
    scanner.finish()
}

struct CrateManifest<'a> {
    root: &'a str,
    name: String,
    version: String,
    build_script: Option<String>,
    build_path: Option<String>,
    library: Result<Option<String>, &'static str>,
    default_exists: bool,
    proc_macro: bool,
    input: InputInfo,
}

impl<'a> CrateManifest<'a> {
    fn read(loaded: &'a LoadedPackage, inventory: &mut dependencies::Inventory) -> Result<Self> {
        let main = package_scan::root_manifest(&loaded.files, "Cargo.toml", "", true)
            .context("Missing Cargo.toml at the crate root")?;
        let root = main
            .path
            .strip_suffix("/Cargo.toml")
            .context("Expected a package directory in the crate")?;
        let value = parse(main.content.as_deref())
            .context("Unreadable, oversized or invalid Cargo.toml")?;
        let package = value
            .get("package")
            .context("Missing [package] in Cargo.toml")?;
        let name = package
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| dependencies::valid_name(s))
            .context("Missing package name")?;
        let version = package
            .get("version")
            .and_then(Value::as_str)
            .context("Missing package version")?;
        ensure!(Version::parse(version).is_ok(), "Invalid package version");
        let input = InputInfo::from_loaded("crate", loaded, Some(&main.path));
        inventory.manifest(&value, "Cargo.toml");
        inventory
            .matches
            .extend(advisories::check(name, version, "Cargo.toml package"));
        let default_exists = loaded.file(&format!("{root}/build.rs")).is_some();
        let build_script = script(package, default_exists);
        let build_path = build_script.as_ref().map(|p| format!("{root}/{p}"));

        Ok(Self {
            root,
            name: name.into(),
            version: version.into(),
            build_script,
            build_path,
            library: library_target(&value, root, loaded),
            default_exists,
            proc_macro: proc_macro(&value),
            input,
        })
    }

    /// Files read as Rust source, whatever their name.
    fn is_rust(&self, file: &LoadedFile) -> bool {
        let path = Some(file.path.as_str());
        let library = self.library.as_ref().ok().and_then(Option::as_deref);
        path == self.build_path.as_deref() || path == library || file.path.ends_with(".rs")
    }

    /// Replace the loader's counts of what it selected by what was analyzed.
    /// The start of an oversized file is only used when it is Rust source.
    fn count_scanned(&mut self, loaded: &LoadedPackage, payload: &PayloadReport) {
        self.input.files_scanned = payload.files.len();
        self.input.bytes_scanned = payload.scanned_bytes;
        self.input.files_partial = loaded
            .files
            .iter()
            .filter(|file| file.partial && self.is_rust(file))
            .count();
        self.input.files_skipped = payload.skipped_files - self.input.files_partial;
    }

    fn missing_build(&self, loaded: &LoadedPackage) -> bool {
        self.build_script
            .as_deref()
            .is_some_and(|s| s.is_empty() || package_scan::unsafe_path_kind(s).is_some())
            || self
                .build_path
                .as_ref()
                .is_some_and(|p| loaded.file(p).is_none_or(|file| file.content.is_none()))
    }

    fn check_layout(&self, loaded: &LoadedPackage, notes: &mut Vec<String>) -> bool {
        let mut paths = HashSet::new();
        let prefix = format!("{}/", self.root);
        let unusual = self.root != format!("{}-{}", self.name, self.version)
            || loaded.files.iter().any(|f| {
                !f.path.starts_with(&prefix) || !paths.insert(&f.path) || f.path.len() > 4096
            });
        if unusual {
            notes.push("Unexpected crate directory, duplicate path, overlong path or file outside the package root. The last root manifest wins.".into());
        }
        let missing_build = self.missing_build(loaded);
        if missing_build {
            notes.push(
                "Declared build script is outside the package, missing or unreadable.".into(),
            );
        }

        if let Err(message) = &self.library {
            notes.push((*message).into());
        }
        !unusual && !missing_build && self.library.is_ok()
    }

    fn original(
        &self,
        loaded: &LoadedPackage,
        inventory: &mut dependencies::Inventory,
        notes: &mut Vec<String>,
    ) -> Option<OriginalManifest> {
        let file = loaded.file(&format!("{}/Cargo.toml.orig", self.root))?;
        let Some(orig) = parse(file.content.as_deref())
            .filter(|v| v.get("package").is_some_and(Value::is_table))
        else {
            inventory.incomplete = true;
            notes.push("Cargo.toml.orig could not be parsed as a package manifest.".into());
            return None;
        };
        inventory.manifest(&orig, "Cargo.toml.orig");
        let pkg = &orig["package"];
        let original = OriginalManifest {
            name: pkg.get("name").and_then(Value::as_str).map(str::to_owned),
            version: pkg
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_owned),
            build_script: script(pkg, self.default_exists),
            proc_macro: proc_macro(&orig),
        };
        if original.name.as_deref().is_some_and(|n| n != self.name)
            || original
                .version
                .as_deref()
                .is_some_and(|v| v != self.version)
            || original.proc_macro != self.proc_macro
            || (self.proc_macro && library_target(&orig, self.root, loaded) != self.library)
            || original.build_script != self.build_script
        {
            notes.push(
                "Cargo.toml and Cargo.toml.orig differ in identity or compile-time targets.".into(),
            );
            inventory.incomplete = true;
        }
        Some(original)
    }

    fn read_lock(
        &self,
        loaded: &LoadedPackage,
        inventory: &mut dependencies::Inventory,
        notes: &mut Vec<String>,
    ) {
        if let Some(file) = loaded.file(&format!("{}/Cargo.lock", self.root)) {
            if !parse(file.content.as_deref())
                .is_some_and(|lock| inventory.lockfile(&lock, (&self.name, &self.version)))
            {
                inventory.incomplete = true;
                notes.push("Cargo.lock was unreadable or lacks the matching local package. Treat its entries as unverified.".into());
            }
        } else {
            notes.push(
                "No Cargo.lock. Transitive and resolved dependency versions are unknown.".into(),
            );
        }
    }
}

fn risk_level(
    findings: &[SourceFinding],
    inventory: &dependencies::Inventory,
    payload: &PayloadReport,
    complete: bool,
) -> &'static str {
    let mut risk = findings
        .first()
        .map_or(1, |f| package_scan::severity_rank(&f.severity));
    if !complete
        || !inventory.matches.is_empty()
        || inventory
            .dependencies
            .iter()
            .any(|dep| !dep.concerns.is_empty())
    {
        risk = risk.max(2);
    }
    let payload_risk = match payload.risk_level.as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        _ => 1,
    };
    match risk.max(payload_risk) {
        4 => "critical",
        3 => "high",
        2 => "medium",
        _ => "low",
    }
}

fn scan_complete(loaded: &LoadedPackage, has_gaps: bool) -> bool {
    !loaded.listing_truncated
        && loaded.files_partial == 0
        && loaded.files_skipped == 0
        && loaded.unsafe_entries_total == 0
        && !has_gaps
}

fn load(path: &Path) -> Result<(LoadedPackage, bool)> {
    ensure!(
        package_scan::sniff(path)? == Some(ContainerKind::TarGz),
        "Expected a gzip-compressed .crate archive"
    );
    package_scan::load_crate(
        path,
        &Selector {
            is_manifest: manifest,
            is_source: |_| true,
        },
    )
}

/// Inspect a local gzip tarball with a Cargo package root, regardless of its
/// filename. Inputs without a readable package manifest are rejected.
pub fn analyze_cargo_package(path: &Path) -> Result<CargoAnalysis> {
    let (loaded, has_gaps) = load(path)?;
    let mut inventory = dependencies::Inventory::default();
    let mut main = CrateManifest::read(&loaded, &mut inventory)?;
    let mut notes = loaded.notes.clone();
    let mut findings = package_scan::unsafe_entry_findings(&loaded);
    notes.extend(package_scan::unsafe_entry_note(&loaded));
    let layout_ok = main.check_layout(&loaded, &mut notes);
    let original_manifest = main.original(&loaded, &mut inventory, &mut notes);
    main.read_lock(&loaded, &mut inventory, &mut notes);
    if inventory.incomplete {
        notes.push("Some package metadata was inconsistent, unreadable or over a limit.".into());
    }
    let payload = inspect_files(&loaded, &main, &mut findings);
    package_scan::sort_findings(&mut findings);
    main.count_scanned(&loaded, &payload);
    let complete =
        payload.complete && layout_ok && !inventory.incomplete && scan_complete(&loaded, has_gaps);
    let risk_level = risk_level(&findings, &inventory, &payload, complete);
    let findings_total = findings.len();
    findings.truncate(MAX_FINDINGS);
    Ok(CargoAnalysis {
        name: main.name,
        version: main.version,
        build_script: main.build_script,
        proc_macro: main.proc_macro,
        original_manifest,
        dependencies: inventory.dependencies,
        locked_packages: inventory.locked,
        advisory_data: advisories::info(),
        vulnerabilities: inventory.matches,
        findings_total,
        findings_returned: findings.len(),
        findings_truncated: findings_total > findings.len(),
        source_findings: findings,
        input: main.input,
        payload,
        risk_level: risk_level.into(),
        complete,
        notes,
    })
}
