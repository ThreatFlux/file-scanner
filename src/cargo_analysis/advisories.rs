//! A small offline index of RustSec advisories (CC0-1.0). Each record links
//! to the exact affected ranges and any conditions on exploitation.
use crate::package_scan::AdvisoryDataInfo;
use semver::Version;
use serde::Serialize;

/// A version match. Registry identity, provenance and reachability are not verified.
#[derive(Debug, Clone, Serialize)]
pub struct CargoAdvisory {
    pub id: &'static str,
    pub url: String,
    pub package: String,
    pub version: String,
    pub evidence: &'static str,
    pub affected: &'static str,
    pub condition: &'static str,
}

pub(super) fn info() -> AdvisoryDataInfo {
    AdvisoryDataInfo {
        source: "RustSec Advisory Database (https://rustsec.org/advisories/, CC0-1.0)".into(),
        last_updated: "2026-12-25".into(),
        newest_advisory: "2024-03-04".into(),
        package_count: 3,
        advisory_count: 3,
        offline: true,
        coverage_note: "Only RUSTSEC-2024-0003 (h2), RUSTSEC-2024-0019 (mio) and RUSTSEC-2022-0090 (libsqlite3-sys). Matches use the claimed crate version, exact crates.io pins in Cargo.toml and crates.io Cargo.lock entries. Prereleases, other registries, ranges and source provenance are not assessed. A lockfile can be stale or forged. Matches do not establish use, reachability or platform applicability.".into(),
    }
}

pub(super) fn check(name: &str, version: &str, evidence: &'static str) -> Option<CargoAdvisory> {
    let v = Version::parse(version).ok()?;
    if !v.pre.is_empty() {
        return None;
    }
    // Build metadata does not affect precedence. The h2 advisory has two
    // disjoint patched ranges (^0.3.24 and >=0.4.2).
    let release = (v.major, v.minor, v.patch);
    let (id, affected, condition) = match name {
        "h2" if release < (0, 3, 24) || ((0, 4, 0)..(0, 4, 2)).contains(&release) => (
            "RUSTSEC-2024-0003",
            "<0.3.24 or >=0.4.0, <0.4.2",
            "HTTP/2 reset queue exhaustion",
        ),
        "mio" if ((0, 7, 2)..(0, 8, 11)).contains(&release) => (
            "RUSTSEC-2024-0019",
            ">=0.7.2, <0.8.11",
            "Windows named pipes",
        ),
        "libsqlite3-sys" if release < (0, 25, 1) => (
            "RUSTSEC-2022-0090",
            "<0.25.1",
            "When using the affected bundled SQLite",
        ),
        _ => return None,
    };
    Some(CargoAdvisory {
        id,
        url: format!("https://rustsec.org/advisories/{id}.html"),
        package: name.into(),
        version: version.into(),
        evidence,
        affected,
        condition,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_patched_branches_unaffected_versions_and_prereleases() {
        assert!(check("h2", "0.3.23", "test").is_some());
        assert!(check("h2", "0.3.24", "test").is_none());
        assert!(check("h2", "0.4.1", "test").is_some());
        assert!(check("h2", "0.4.2", "test").is_none());
        assert!(check("h2", "0.4.1-rc1", "test").is_none());
        assert!(check("mio", "0.7.1", "test").is_none());
        assert!(check("mio", "0.8.10", "test").is_some());
        assert!(check("mio", "0.8.11", "test").is_none());
        assert!(check("libsqlite3-sys", "0.25.0+build", "test").is_some());
        assert!(check("libsqlite3-sys", "0.25.1", "test").is_none());
    }
}
