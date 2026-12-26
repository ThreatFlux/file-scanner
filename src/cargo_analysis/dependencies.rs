use super::{advisories, CargoAdvisory};
use crate::package_scan::{edit_distance, MAX_DEPENDENCY_ENTRIES};
use semver::{Version, VersionReq};
use serde::Serialize;
use toml::Value;

#[derive(Debug, Clone, Serialize)]
pub struct CargoDependency {
    pub manifest: &'static str,
    pub section: &'static str,
    pub target: Option<String>,
    pub name: String,
    pub alias: Option<String>,
    pub requirement: Option<String>,
    pub source: &'static str,
    pub possible_typo_of: Option<&'static str>,
    pub concerns: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: &'static str,
}

#[derive(Default)]
pub(super) struct Inventory {
    pub dependencies: Vec<CargoDependency>,
    pub locked: Vec<LockedPackage>,
    pub matches: Vec<CargoAdvisory>,
    pub incomplete: bool,
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
}

fn similar(name: &str) -> Option<&'static str> {
    const COMMON: &[&str] = &[
        "anyhow",
        "clap",
        "futures",
        "hyper",
        "libc",
        "rand",
        "regex",
        "reqwest",
        "serde",
        "serde_json",
        "thiserror",
        "tokio",
        "tracing",
        "uuid",
    ];
    if !(4..=12).contains(&name.len()) || COMMON.contains(&name) {
        return None;
    }
    COMMON
        .iter()
        .copied()
        .find(|other| other.len().abs_diff(name.len()) <= 1 && edit_distance(name, other) == 1)
}

// Never return registry URLs, which can embed credentials.
fn lock_source(source: Option<&str>) -> &'static str {
    match source {
        Some(
            "registry+https://github.com/rust-lang/crates.io-index"
            | "sparse+https://index.crates.io/",
        ) => "crates.io",
        Some(s) if s.starts_with("git+") => "git",
        Some(_) => "other",
        None => "local",
    }
}

impl Inventory {
    pub fn manifest(&mut self, value: &Value, manifest: &'static str) {
        // Only validate metadata we consume. In a pre-normalization manifest
        // the version may be inherited from the parent workspace.
        if let Some(pkg) = value.get("package") {
            self.incomplete |= !pkg
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(valid_name)
                || !pkg.get("version").is_some_and(|v| {
                    v.as_str().is_some_and(|s| Version::parse(s).is_ok())
                        || (manifest == "Cargo.toml.orig"
                            && v.get("workspace").and_then(Value::as_bool) == Some(true))
                })
                || pkg
                    .get("build")
                    .is_some_and(|v| v.as_bool().is_none() && v.as_str().is_none_or(str::is_empty));
        }
        if let Some(lib) = value.get("lib") {
            self.incomplete |= !lib.is_table()
                || ["proc-macro", "proc_macro"]
                    .iter()
                    .any(|key| lib.get(*key).is_some_and(|v| v.as_bool().is_none()))
                || ["crate-type", "crate_type"].iter().any(|key| {
                    lib.get(*key).is_some_and(|v| {
                        v.as_array()
                            .is_none_or(|types| types.iter().any(|t| !t.is_str()))
                    })
                });
        }
        self.incomplete |= value.get("target").is_some_and(|v| !v.is_table());
        self.sections(value, manifest, None);
        if let Some(targets) = value.get("target").and_then(Value::as_table) {
            for (target, entries) in targets {
                self.incomplete |= !entries.is_table();
                self.sections(entries, manifest, Some(target));
            }
        }
    }

    fn sections(&mut self, value: &Value, manifest: &'static str, target: Option<&str>) {
        for section in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "dev_dependencies",
            "build_dependencies",
        ] {
            let Some(declared) = value.get(section) else {
                continue;
            };
            let Some(table) = declared.as_table() else {
                self.incomplete = true;
                continue;
            };
            for (alias, spec) in table {
                if self.dependencies.len() >= MAX_DEPENDENCY_ENTRIES {
                    self.incomplete = true;
                    return;
                }
                let name = spec.get("package").and_then(Value::as_str).unwrap_or(alias);
                let requirement = spec
                    .as_str()
                    .or_else(|| spec.get("version").and_then(Value::as_str));
                let malformed = !valid_name(alias)
                    || !valid_name(name)
                    || requirement.is_some_and(|s| VersionReq::parse(s).is_err())
                    || [
                        "git",
                        "path",
                        "registry",
                        "registry-index",
                        "version",
                        "package",
                        "rev",
                    ]
                    .iter()
                    .any(|key| {
                        spec.get(*key)
                            .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
                    })
                    || spec
                        .get("workspace")
                        .is_some_and(|v| v.as_bool() != Some(true));
                self.incomplete |= malformed;
                let mut concerns = Vec::new();
                let source = if spec.get("git").is_some() {
                    if spec.get("rev").is_none() {
                        concerns.push("git dependency without a revision");
                    }
                    "git"
                } else if spec.get("path").is_some() {
                    "path"
                } else if spec.get("workspace").is_some() {
                    "workspace"
                } else if spec.get("registry").is_some() || spec.get("registry-index").is_some() {
                    concerns.push("alternative registry");
                    "other"
                } else {
                    if requirement.is_none() {
                        self.incomplete = true;
                    }
                    "crates.io"
                };
                if requirement.is_some_and(|r| r.trim() == "*") {
                    concerns.push("unrestricted version");
                }
                let possible_typo_of = similar(name);
                if possible_typo_of.is_some() {
                    concerns.push("one edit from a common crate name");
                }
                // Published Cargo.toml controls resolution. Never treat the
                // original manifest or a compatible version range as a pin.
                if !malformed && source == "crates.io" && manifest == "Cargo.toml" {
                    if let Some(pin) = requirement.and_then(|s| s.trim().strip_prefix('=')) {
                        self.matches.extend(advisories::check(
                            name,
                            pin.trim(),
                            "exact Cargo.toml pin",
                        ));
                    }
                }
                if target.is_some_and(|s| s.len() > 256) {
                    self.incomplete = true;
                }
                self.dependencies.push(CargoDependency {
                    manifest,
                    section,
                    target: target.map(|s| s.chars().take(256).collect()),
                    name: name.into(),
                    alias: (alias != name).then(|| alias.clone()),
                    requirement: requirement.map(str::to_owned),
                    source,
                    possible_typo_of,
                    concerns,
                });
            }
        }
    }

    pub fn lockfile(&mut self, lock: &Value, root: (&str, &str)) -> bool {
        let Some(packages) = lock.get("package").and_then(Value::as_array) else {
            self.incomplete = true;
            return false;
        };
        self.incomplete |= lock
            .get("version")
            .is_some_and(|v| !matches!(v.as_integer(), Some(1..=4)));
        let mut found_root = false;
        self.incomplete |= packages.len() > MAX_DEPENDENCY_ENTRIES;
        for entry in packages.iter().take(MAX_DEPENDENCY_ENTRIES) {
            let (Some(name), Some(version)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("version").and_then(Value::as_str),
            ) else {
                self.incomplete = true;
                continue;
            };
            if !valid_name(name)
                || Version::parse(version).is_err()
                || entry
                    .get("source")
                    .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
            {
                self.incomplete = true;
                continue;
            }
            let source = lock_source(entry.get("source").and_then(Value::as_str));
            if source == "crates.io" {
                self.matches
                    .extend(advisories::check(name, version, "Cargo.lock"));
            }
            found_root |= source == "local" && (name, version) == root;
            self.locked.push(LockedPackage {
                name: name.into(),
                version: version.into(),
                source,
            });
        }
        found_root
    }
}
