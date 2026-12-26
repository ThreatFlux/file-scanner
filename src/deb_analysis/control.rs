//! The binary control file is one Deb822 paragraph. Dependency alternatives
//! stay grouped so an alternative is never reported as an installed package.

use std::collections::{btree_map::Entry, BTreeMap};

use anyhow::{ensure, Context, Result};
use debversion::Version;
use serde::Serialize;

use crate::package_scan::{AdvisoryDataInfo, MAX_DEPENDENCY_ENTRIES};

pub(super) struct Manifest {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub source: Option<String>,
    pub maintainer: Option<String>,
    pub description: Option<String>,
    pub dependencies: BTreeMap<String, Vec<String>>,
}

fn control_fields(text: &str) -> Result<BTreeMap<String, String>> {
    ensure!(!text.contains('\0'), "NUL in control file");
    let mut fields = BTreeMap::new();
    let mut current: Option<&mut String> = None;
    for line in text.trim_end().lines() {
        if line.starts_with([' ', '\t']) {
            let value = current
                .as_mut()
                .context("Unexpected continuation in control")?;
            value.push(' ');
            value.push_str(line.trim());
        } else {
            let (key, value) = line
                .split_once(':')
                .context("Invalid control field or extra paragraph")?;
            ensure!(
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic()) && fields.len() < 1024,
                "Invalid or excessive Debian control fields"
            );
            let key = key.to_ascii_lowercase();
            let Entry::Vacant(slot) = fields.entry(key) else {
                anyhow::bail!("Duplicate Debian control field");
            };
            current = Some(slot.insert(value.trim().to_owned()));
        }
    }
    Ok(fields)
}

fn dependency_groups(
    fields: &mut BTreeMap<String, String>,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut dependencies = BTreeMap::new();
    let mut total = 0;
    for key in [
        "Pre-Depends",
        "Depends",
        "Recommends",
        "Suggests",
        "Enhances",
        "Breaks",
        "Conflicts",
        "Provides",
        "Replaces",
    ] {
        if let Some(value) = fields.remove(&key.to_ascii_lowercase()) {
            let mut groups = Vec::new();
            for group in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                total += 1;
                ensure!(
                    total <= MAX_DEPENDENCY_ENTRIES,
                    "Too many Debian dependency groups"
                );
                groups.push(group.to_string());
            }
            dependencies.insert(key.to_owned(), groups);
        }
    }
    Ok(dependencies)
}

pub(super) fn parse(text: &str) -> Result<Manifest> {
    let mut fields = control_fields(text)?;
    let mut required = |key: &str| {
        fields
            .remove(key)
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.contains(char::is_whitespace))
            .with_context(|| format!("Missing or invalid Debian {key} field"))
    };
    let package = required("package")?;
    let version = required("version")?;
    let architecture = required("architecture")?;
    ensure!(version.parse::<Version>().is_ok(), "Invalid Debian version");
    let dependencies = dependency_groups(&mut fields)?;
    Ok(Manifest {
        package,
        version,
        architecture,
        source: fields.remove("source"),
        maintainer: fields.remove("maintainer"),
        description: fields.remove("description"),
        dependencies,
    })
}

/// A version match, not a determination of exploitability. A dependency match
/// describes an exact declared pin, even when it is one of several alternatives.
#[derive(Debug, Clone, Serialize)]
pub struct DebAdvisory {
    pub cve: String,
    pub url: String,
    pub release: String,
    pub package: String,
    pub version: String,
    pub fixed_in: String,
    pub relationship: String,
}

struct Rule {
    cve: &'static str,
    source: &'static str,
    binaries: &'static [&'static str],
    release: &'static str,
    first_checked: &'static str,
    fixed: &'static str,
}

// Debian Security Tracker fixed versions for the specific branches below.
// The lower bounds deliberately narrow the check to reviewed version lines.
// https://security-tracker.debian.org/tracker/CVE-2023-4911
// https://security-tracker.debian.org/tracker/CVE-2024-6387
// https://security-tracker.debian.org/tracker/CVE-2024-3094
const RULES: &[Rule] = &[
    Rule {
        cve: "CVE-2023-4911",
        source: "glibc",
        binaries: &["libc6"],
        release: "bullseye",
        first_checked: "2.31-12",
        fixed: "2.31-13+deb11u7",
    },
    Rule {
        cve: "CVE-2023-4911",
        source: "glibc",
        binaries: &["libc6"],
        release: "bookworm",
        first_checked: "2.36-9",
        fixed: "2.36-9+deb12u3",
    },
    Rule {
        cve: "CVE-2024-6387",
        source: "openssh",
        binaries: &["openssh-server"],
        release: "bookworm",
        first_checked: "1:9.2p1-2",
        fixed: "1:9.2p1-2+deb12u3",
    },
    Rule {
        cve: "CVE-2024-3094",
        source: "xz-utils",
        binaries: &["xz-utils", "liblzma5"],
        release: "unstable",
        first_checked: "5.6.0",
        fixed: "5.6.1+really5.4.5-1",
    },
];

pub(super) fn advisory_data() -> AdvisoryDataInfo {
    AdvisoryDataInfo {
        source: "Debian Security Tracker (curated subset)".into(),
        last_updated: "2026-12-26".into(),
        newest_advisory: "2024-07-01".into(),
        package_count: 4,
        advisory_count: 3,
        offline: true,
        coverage_note: "Only selected Debian versions of libc6, openssh-server, xz-utils and liblzma5 are compared. Checks the package and exact Depends/Pre-Depends pins, including alternatives. Release and provenance are inferred from versions. Installed dependencies, derivative distributions and private backports cannot be verified. No match does not establish safety.".into(),
    }
}

/// A binary can be rebuilt with a different version from its source. Only
/// substitute a source version if the entire optional field is well formed.
fn parse_source(field: &str) -> Option<(&str, Option<&str>)> {
    let (name, version) = if let Some((name, rest)) = field.split_once('(') {
        let version = rest.strip_suffix(')')?.trim();
        if version.is_empty() || version.len() > 256 || version.contains(char::is_whitespace) {
            return None;
        }
        version.parse::<Version>().ok()?;
        (name.trim_end(), Some(version))
    } else {
        (field, None)
    };
    (name.len() >= 2
        && name.len() <= 256
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)))
    .then_some((name, version))
}

impl Manifest {
    pub fn advisories(&self, notes: &mut Vec<String>) -> Vec<DebAdvisory> {
        let mut matches = Vec::new();
        let (source, version) = match self.source.as_deref() {
            Some(field) => match parse_source(field) {
                Some((source, version)) => (Some(source), version.unwrap_or(&self.version)),
                None => {
                    notes.push("Malformed Debian Source field. Advisory checks used the binary version instead.".into());
                    (None, self.version.as_str())
                }
            },
            None => (None, self.version.as_str()),
        };
        check(&mut matches, &self.package, version, source, "Package");
        for key in ["Pre-Depends", "Depends"] {
            for group in self.dependencies.get(key).into_iter().flatten() {
                for alternative in group.split('|') {
                    let Some((name, constraint)) = alternative.split_once('(') else {
                        continue;
                    };
                    let Some(pin) = constraint
                        .trim()
                        .strip_prefix('=')
                        .and_then(|s| s.strip_suffix(')'))
                    else {
                        continue;
                    };
                    let name = name.split(':').next().unwrap_or_default().trim();
                    check(&mut matches, name, pin.trim(), None, key);
                    if matches.len() >= super::MAX_FINDINGS {
                        notes.push("Debian advisory matching stopped after 100 results".into());
                        return matches;
                    }
                }
            }
        }
        matches
    }
}

fn check(
    matches: &mut Vec<DebAdvisory>,
    name: &str,
    version: &str,
    source: Option<&str>,
    relationship: &str,
) {
    if version.len() > 256 || version.contains("ubuntu") || version.contains("~bpo") {
        return;
    }
    for rule in RULES {
        if !rule.binaries.contains(&name) || source.is_some_and(|s| s != rule.source) {
            continue;
        }
        let (Ok(value), Ok(start), Ok(fixed)) = (
            version.parse::<Version>(),
            rule.first_checked.parse::<Version>(),
            rule.fixed.parse::<Version>(),
        ) else {
            continue;
        };
        if (start..fixed).contains(&value) {
            matches.push(DebAdvisory {
                cve: rule.cve.into(),
                url: format!("https://security-tracker.debian.org/tracker/{}", rule.cve),
                release: rule.release.into(),
                package: name.into(),
                version: version.into(),
                fixed_in: rule.fixed.into(),
                relationship: relationship.into(),
            });
        }
    }
}
