//! Offline Cargo package triage. No unpacking, Cargo invocation, dependency
//! resolution, macro expansion or compilation is performed.
mod advisories;
mod dependencies;
#[cfg(test)]
mod tests;

use crate::package_payload::{PayloadReport, PayloadScanner};
use crate::package_scan::{
    self, AdvisoryDataInfo, ContainerKind, InputInfo, LoadedPackage, Selector, SourceFinding,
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
    pub source_findings: Vec<SourceFinding>,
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

fn parse(bytes: Option<&[u8]>) -> Option<Value> {
    // Do not reflect parser errors, which include untrusted package text.
    toml::from_str(std::str::from_utf8(bytes?).ok()?).ok()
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
fn script_path(raw: &str) -> String {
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

fn script(package: &Value, default_exists: bool) -> Option<String> {
    match package.get("build") {
        Some(Value::Boolean(false)) => None,
        Some(Value::String(path)) => Some(script_path(path)),
        Some(Value::Boolean(true)) => Some("build.rs".into()),
        _ if default_exists => Some("build.rs".into()),
        _ => None,
    }
}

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
            file: path.into(),
            line: text[..hit.start()].bytes().filter(|&b| b == b'\n').count() + 1,
            evidence: hit.as_str().chars().take(160).collect(),
            in_comment: false,
        });
    }
}

fn inspect_files(
    loaded: &LoadedPackage,
    build: Option<&str>,
    macros: bool,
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
        let build_script = build == Some(file.path.as_str());
        if build_script || file.path.ends_with(".rs") {
            rust_findings(
                path,
                &content[..content.len().min(package_scan::MAX_FILE_BYTES)],
                build_script || macros,
                findings,
            );
        }
    }
    scanner.finish()
}

/// Inspect a local gzip tarball with a Cargo package root, regardless of its
/// filename. Inputs without a readable package manifest are rejected.
pub fn analyze_cargo_package(path: &Path) -> Result<CargoAnalysis> {
    ensure!(
        package_scan::sniff(path)? == Some(ContainerKind::TarGz),
        "Expected a gzip-compressed .crate archive"
    );
    let loaded = package_scan::load_crate(
        path,
        &Selector {
            is_manifest: manifest,
            is_source: |_| true,
        },
    )?;
    let main = package_scan::root_manifest(&loaded.files, "Cargo.toml", "", true)
        .context("Missing Cargo.toml at the crate root")?;
    let root = main
        .path
        .strip_suffix("/Cargo.toml")
        .context("Expected a package directory in the crate")?;
    let value =
        parse(main.content.as_deref()).context("Unreadable, oversized or invalid Cargo.toml")?;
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
    let input = InputInfo::from_loaded("crate", &loaded, Some(&main.path));
    let mut notes = loaded.notes.clone();
    let mut findings = package_scan::unsafe_entry_findings(&loaded);
    notes.extend(package_scan::unsafe_entry_note(&loaded));
    let mut paths = HashSet::new();
    let prefix = format!("{root}/");
    let unusual = root != format!("{name}-{version}")
        || loaded
            .files
            .iter()
            .any(|f| !f.path.starts_with(&prefix) || !paths.insert(&f.path) || f.path.len() > 4096);
    if unusual {
        notes.push("Unexpected crate directory, duplicate path, overlong path or file outside the package root. The last root manifest wins.".into());
    }
    let mut inventory = dependencies::Inventory::default();
    inventory.manifest(&value, "Cargo.toml");
    inventory
        .matches
        .extend(advisories::check(name, version, "Cargo.toml package"));
    let default_exists = loaded.file(&format!("{root}/build.rs")).is_some();
    let build_script = script(package, default_exists);
    let build_path = build_script.as_ref().map(|p| format!("{root}/{p}"));
    let missing_build = build_script
        .as_deref()
        .is_some_and(|s| s.is_empty() || package_scan::unsafe_path_kind(s).is_some())
        || build_path
            .as_ref()
            .is_some_and(|p| loaded.file(p).is_none_or(|file| file.content.is_none()));
    if missing_build {
        notes.push("Declared build script is outside the package, missing or unreadable.".into());
    }
    let original_manifest = loaded
        .file(&format!("{root}/Cargo.toml.orig"))
        .and_then(|file| {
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
                build_script: script(pkg, default_exists),
                proc_macro: proc_macro(&orig),
            };
            if original.name.as_deref().is_some_and(|n| n != name)
                || original.version.as_deref().is_some_and(|v| v != version)
                || original.proc_macro != proc_macro(&value)
                || original.build_script != build_script
            {
                notes.push(
                    "Cargo.toml and Cargo.toml.orig differ in identity or compile-time targets."
                        .into(),
                );
                inventory.incomplete = true;
            }
            Some(original)
        });
    if let Some(file) = loaded.file(&format!("{root}/Cargo.lock")) {
        if !parse(file.content.as_deref())
            .is_some_and(|lock| inventory.lockfile(&lock, (name, version)))
        {
            inventory.incomplete = true;
            notes.push("Cargo.lock was unreadable or lacks the matching local package. Treat its entries as unverified.".into());
        }
    } else {
        notes
            .push("No Cargo.lock. Transitive and resolved dependency versions are unknown.".into());
    }
    if inventory.incomplete {
        notes.push("Some package metadata was inconsistent, unreadable or over a limit.".into());
    }
    let proc_macro = proc_macro(&value);
    let payload = inspect_files(&loaded, build_path.as_deref(), proc_macro, &mut findings);
    package_scan::sort_findings(&mut findings);
    let complete = payload.complete
        && !loaded.listing_truncated
        && input.incomplete_reason().is_none()
        && !inventory.incomplete
        && !missing_build
        && !unusual
        && loaded.unsafe_entries_total == 0
        && !loaded
            .notes
            .iter()
            .any(|n| n.contains("after its last gzip member"));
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
    let risk_level = match risk.max(payload_risk) {
        4 => "critical",
        3 => "high",
        2 => "medium",
        _ => "low",
    };
    Ok(CargoAnalysis {
        name: name.into(),
        version: version.into(),
        build_script,
        proc_macro,
        original_manifest,
        dependencies: inventory.dependencies,
        locked_packages: inventory.locked,
        advisory_data: advisories::info(),
        vulnerabilities: inventory.matches,
        source_findings: findings,
        input,
        payload,
        risk_level: risk_level.into(),
        complete,
        notes,
    })
}
