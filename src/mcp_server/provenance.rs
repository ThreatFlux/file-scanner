//! Offline reference hashes. Only the operator can supply a catalog at startup.
//! A tool argument or an identifier found in the sample cannot change it.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub repository: String,
    pub tag: String,
    pub asset: String,
    pub asset_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    pub sha256: String,
}

#[derive(Default, Debug, Clone)]
pub struct ReleaseCatalog(BTreeMap<String, Release>);

pub(crate) fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}

impl ReleaseCatalog {
    /// Load once, outside the MCP request path. Reject ambiguous entries and
    /// ill-formed digests before starting a server that depends on them.
    pub fn load(path: &Path) -> Result<Self> {
        const LIMIT: u64 = 4 << 20;
        ensure!(path.is_file(), "release catalog must be a regular file");
        let mut bytes = Vec::new();
        File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= LIMIT, "release catalog exceeds 4 MiB");
        let releases: Vec<Release> = serde_json::from_slice(&bytes)?;
        let mut catalog = Self::default();
        for release in releases {
            ensure!(
                is_sha256(&release.sha256) && is_sha256(&release.asset_sha256),
                "each release requires SHA-256 hex digests for the asset and file"
            );
            ensure!(
                release.member.is_some()
                    || release.sha256.eq_ignore_ascii_case(&release.asset_sha256),
                "a raw asset must have the same digest as its file"
            );
            for label in [
                Some(&release.repository),
                Some(&release.tag),
                Some(&release.asset),
                release.member.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                ensure!(
                    !label.is_empty() && label.len() <= 256 && !label.contains(char::is_control),
                    "invalid release catalog label"
                );
            }
            let hash = release.sha256.to_ascii_lowercase();
            ensure!(
                catalog.0.insert(hash, release).is_none(),
                "duplicate release digest"
            );
        }
        Ok(catalog)
    }

    pub(crate) fn lookup(&self, sha256: &str) -> Option<&Release> {
        self.0.get(sha256)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalog_enforces_digest_label_and_size_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.json");
        let reference = "A".repeat(64);
        let record = json!({"repository":"org/tool", "tag":"v1", "asset":"tool",
            "asset_sha256":reference, "sha256":reference});
        let load = |rows: serde_json::Value| {
            std::fs::write(&path, rows.to_string()).unwrap();
            ReleaseCatalog::load(&path)
        };
        let valid = load(json!([record])).unwrap();
        assert!(valid.lookup(&reference.to_ascii_lowercase()).is_some());
        assert!(valid.lookup(&"0".repeat(64)).is_none());
        assert!(load(json!([record, record])).is_err());
        for (field, value) in [
            ("sha256", "x".repeat(64)),
            ("asset_sha256", "b".repeat(64)),
            ("tag", "é".repeat(129)),
            ("asset", "bad\u{85}name".into()),
            ("repository", String::new()),
            ("unexpected", "x".into()),
        ] {
            let mut bad = record.clone();
            bad[field] = value.into();
            assert!(load(json!([bad])).is_err(), "{field}");
        }
        let mut member = record;
        member["member"] = "bin/tool".into();
        member["asset_sha256"] = "0".repeat(64).into();
        assert!(load(json!([member])).is_ok());
        File::create(&path).unwrap().set_len((4 << 20) + 1).unwrap();
        assert!(ReleaseCatalog::load(&path).is_err());
        assert!(ReleaseCatalog::load(dir.path()).is_err());
    }
}
