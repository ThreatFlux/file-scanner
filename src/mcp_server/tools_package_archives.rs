//! Offline analysis of single-file packages. Cache only content-derived data.
//! Every page is bound to an admitted snapshot, even on a cache hit.

use super::{
    output::{
        fit_rows, input_schema_with_budget, page, parse_request, respond, tool_error,
        DEFAULT_LIMIT, MAX_OUTPUT_BYTES, MIN_OUTPUT_BYTES,
    },
    snapshot::{Admission, Snapshot},
    FileScannerMcp,
};
use rmcp::{
    model::{CallToolResult, JsonObject},
    schemars, tool, tool_router, ErrorData,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone, Copy, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Section {
    #[default]
    Summary,
    Files,
    Findings,
    Dependencies,
    Vulnerabilities,
    LockedPackages,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Request {
    /// Absolute path to one local package file.
    package_path: String,
    /// Summary by default. Use locked_packages only for Cargo.lock.
    section: Option<Section>,
    /// Pass the previous report_id on follow-ups. Without it this is an independent call.
    /// If it changes, discard earlier pages and restart from the summary.
    report_id: Option<String>,
    /// Zero-based position in the requested list. Pair next_offset with report_id.
    offset: Option<usize>,
    /// Maximum rows to return.
    limit: Option<usize>,
}

#[derive(Clone, Copy)]
enum Package {
    Deb,
    Cargo,
}

impl Package {
    fn tool(self) -> &'static str {
        match self {
            Self::Deb => "analyze_deb_package",
            Self::Cargo => "analyze_cargo_package",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Deb => "package:deb:v3",
            Self::Cargo => "package:cargo:v4",
        }
    }

    fn scan(self, path: &std::path::Path) -> anyhow::Result<Value> {
        match self {
            Self::Deb => {
                let report = crate::deb_analysis::analyze_deb_package(path)?;
                // One row per relationship, so long Depends fields are pageable.
                let mut value = serde_json::to_value(&report)?;
                let mut relationships = Vec::new();
                for (field, entries) in report.dependencies {
                    for entry in entries {
                        relationships.push(json!({"field": field, "relationship": entry}));
                    }
                }
                value["dependencies"] = relationships.into();
                Ok(value)
            }
            Self::Cargo => Ok(serde_json::to_value(
                crate::cargo_analysis::analyze_cargo_package(path)?,
            )?),
        }
    }
}

#[tool_router(router = package_archives_router, vis = "pub(crate)")]
impl FileScannerMcp {
    #[tool(
        name = "analyze_deb_package",
        title = "Analyze Debian package",
        description = "Inspect a local .deb offline. Read control metadata, dependencies, maintainer scripts, installed files and a limited set of Debian advisories. Nothing is installed or run. Check complete and notes. Page files for YARA, hashes, entropy and native binary details.",
        input_schema = input_schema_with_budget::<Request>(),
        annotations(title = "Analyze Debian package", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn analyze_deb_package_tool(
        &self,
        args: JsonObject,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.archive_package_call(Package::Deb, args).await)
    }

    #[tool(
        name = "analyze_cargo_package",
        title = "Analyze Cargo package",
        description = "Inspect a local Rust .crate offline. Check manifests, build scripts, proc macros, dependencies, Cargo.lock, Rust source and a limited set of RustSec advisories. Nothing is built or run. Check complete and notes. Page files for YARA, hashes, entropy and native binary details.",
        input_schema = input_schema_with_budget::<Request>(),
        annotations(title = "Analyze Cargo package", read_only_hint = true, destructive_hint = false, idempotent_hint = true, open_world_hint = false)
    )]
    async fn analyze_cargo_package_tool(
        &self,
        args: JsonObject,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.archive_package_call(Package::Cargo, args).await)
    }
}

impl FileScannerMcp {
    async fn archive_package_call(&self, package: Package, args: JsonObject) -> CallToolResult {
        if let Some(refused) = self.isolation_refusal(package.tool(), &args) {
            return refused;
        }
        let (request, budget, _) = match parse_request::<Request>(args) {
            Ok(parsed) => parsed,
            Err(message) => return tool_error(message),
        };
        if matches!(
            (package, request.section),
            (Package::Deb, Some(Section::LockedPackages))
        ) {
            return tool_error("locked_packages is only available for Cargo packages");
        }
        let admission = match Admission::new(&self.state.path_policy(), &request.package_path) {
            Ok(value) => value,
            Err(message) => return tool_error(message),
        };
        let state = Arc::clone(&self.state);
        let result = self
            .state
            .run_blocking(package.tool(), move || {
                build_reply(&state, admission, package, &request, budget)
            })
            .await;
        match result {
            Ok(Ok(reply)) => reply,
            Ok(Err(message)) | Err(message) => tool_error(message),
        }
    }
}

/// The kinds of finding, in the order they are listed. Every row carries its
/// kind, so an informational YARA match is not mistaken for a detection.
const FINDING_KINDS: [&str; 4] = ["package", "script", "yara", "yara_weak"];

/// The findings of the package itself and of the files in it.
fn all_findings(full: &Value, package: Package) -> Vec<(&'static str, Value)> {
    let rows = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let mut findings = match package {
        Package::Deb => rows(&full["findings"]),
        Package::Cargo => rows(&full["source_findings"]),
    }
    .into_iter()
    .map(|finding| ("package", finding))
    .collect::<Vec<_>>();
    let files = full["payload"]["files"].as_array();
    for file in files.into_iter().flatten() {
        findings.extend(
            rows(&file["script_findings"])
                .into_iter()
                .map(|finding| ("script", finding)),
        );
        for mut hit in rows(&file["yara_matches"]) {
            hit["file"] = file["path"].clone();
            let weak = hit["metadata"]["evidence_strength"] == "weak"
                || hit["metadata"]["severity"] == "low";
            findings.push((if weak { "yara_weak" } else { "yara" }, hit));
        }
    }
    findings.sort_by_key(|(kind, _)| FINDING_KINDS.iter().position(|k| k == kind));
    findings
}

fn section_view(full: &Value, request: &Request, package: Package) -> Value {
    let section = request.section.unwrap_or_default();
    let payload = &full["payload"];
    let findings;
    let selected = match section {
        Section::Files => &payload["files"],
        Section::Findings => {
            findings = all_findings(full, package)
                .into_iter()
                .map(|(kind, finding)| json!({"kind": kind, "finding": finding}))
                .collect::<Value>();
            &findings
        }
        Section::Dependencies => &full["dependencies"],
        Section::LockedPackages => &full["locked_packages"],
        Section::Vulnerabilities => &full["vulnerabilities"],
        Section::Summary => return summary(full, request, package),
    };
    let mut value = page(
        selected.as_array().map_or(&[][..], Vec::as_slice),
        request.offset.unwrap_or_default(),
        request.limit.unwrap_or(DEFAULT_LIMIT),
    );
    value["section"] = json!(section);
    value
}

// The same file can produce different rows after a retry. Hash the whole
// report once before caching, independently of page size, path and budget.
fn report_id(package: Package, sha256: &str, report: &Value) -> Result<String, String> {
    let mut hasher = blake3::Hasher::new();
    serde_json::to_writer(&mut hasher, &(package.key(), sha256, report))
        .map_err(|error| format!("Cannot identify the package report: {error}"))?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn report_view(full: &Value, request: &Request, package: Package) -> Result<Value, String> {
    if request
        .report_id
        .as_deref()
        .is_some_and(|id| full["report_id"] != id)
    {
        return Err(
            "The package report no longer matches report_id. Discard earlier pages and \
                    restart from the summary without report_id."
                .into(),
        );
    }
    let mut value = section_view(full, request, package);
    value["report_id"] = full["report_id"].clone();
    value["complete"] = full["complete"].clone();
    value["risk_level"] = full["risk_level"].clone();
    value["retryable"] = full["payload"]["retryable"].clone();
    if matches!(
        request.section.unwrap_or_default(),
        Section::Summary | Section::Findings
    ) {
        value["package_findings_total"] = full["findings_total"].clone();
        value["package_findings_truncated"] = full["findings_truncated"].clone();
    }
    Ok(value)
}

fn build_reply(
    state: &super::ServerState,
    admission: Admission,
    package: Package,
    request: &Request,
    budget: usize,
) -> Result<CallToolResult, String> {
    let input = Snapshot::capture(admission)?;
    let cache = state.section_cache();
    let (full, status) = if let Some(hit) = cache.get(&input.sha256, package.key()) {
        (hit, "hit")
    } else {
        let mut report = package
            .scan(&input.data)
            .map_err(|e| format!("Package analysis failed: {e:#}"))?;
        report["report_id"] = report_id(package, &input.sha256, &report)?.into();
        if report["payload"]["retryable"] == false {
            cache.put(&input.sha256, package.key(), &report);
        }
        (Arc::new(report), "miss")
    };
    input.verify_source()?;
    let mut value = report_view(&full, request, package)?;
    value["sha256"] = input.sha256.clone().into();
    value["cache"] = status.into();
    if let Some(total) = value["total"].as_u64() {
        fit_rows(
            &mut value,
            "items",
            budget.clamp(MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES),
            request.offset.unwrap_or_default(),
            total as usize,
        );
    }
    Ok(respond(value, budget))
}

/// Row counts, findings by kind and the follow-up calls that list the rows.
fn overview(full: &Value, request: &Request, package: Package) -> (Value, Value, Vec<Value>) {
    let findings = all_findings(full, package);
    let mut kinds = json!({});
    for kind in FINDING_KINDS {
        kinds[kind] = findings.iter().filter(|(k, _)| *k == kind).count().into();
    }
    let mut counts = json!({});
    let mut steps = Vec::new();
    for (key, gives) in [
        (
            "files",
            "File hashes, entropy, YARA matches and executable details",
        ),
        (
            "findings",
            "Package, script and YARA findings grouped by kind",
        ),
        ("dependencies", "Declared dependency relationships"),
        ("locked_packages", "Package versions recorded in Cargo.lock"),
        ("vulnerabilities", "Matches from the offline advisory index"),
    ] {
        let count = match key {
            "files" => full["payload"]["files"].as_array().map(Vec::len),
            "findings" => Some(findings.len()),
            _ => full[key].as_array().map(Vec::len),
        };
        let Some(count) = count else { continue };
        counts[key] = count.into();
        if count > 0 {
            steps.push(json!({
                "tool": package.tool(),
                "arguments": {
                    "package_path": request.package_path,
                    "section": key,
                    "report_id": full["report_id"],
                },
                "gives": gives,
            }));
        }
    }
    (counts, kinds, steps)
}

fn summary(full: &Value, request: &Request, package: Package) -> Value {
    let payload = &full["payload"];
    let (counts, kinds, steps) = overview(full, request, package);
    json!({
        "section": Section::Summary,
        "package": full.get("package").or_else(|| full.get("name")),
        "version": full["version"],
        "architecture": full["architecture"],
        "source": full["source"],
        "maintainer": full["maintainer"],
        "description": full["description"].as_str().map(|text| crate::archive_analysis::capped_text(text, 512)),
        "build_script": full["build_script"],
        "proc_macro": full["proc_macro"],
        "original_manifest": full["original_manifest"],
        "maintainer_scripts": full["maintainer_scripts"],
        "notes": full["notes"],
        "information": full["information"],
        "payload_notes": payload["notes"],
        "payload_risk": payload["risk_level"],
        "skipped_files": payload["skipped_files"],
        "scanned_bytes": payload["scanned_bytes"],
        "advisory_data": full["advisory_data"],
        "counts": counts,
        "finding_kinds": kinds,
        "next_steps": steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_page_counts_only_retained_rows() {
        let request: Request = serde_json::from_value(json!({
            "package_path": "fixture", "section": "findings", "limit": 1
        }))
        .unwrap();
        for (package, key) in [
            (Package::Deb, "findings"),
            (Package::Cargo, "source_findings"),
        ] {
            let full = json!({
                (key): ["first", "second"],
                "findings_total": 10,
                "findings_truncated": true,
                "payload": {"files": [{"script_findings": ["third"]}]},
            });
            let page = report_view(&full, &request, package).unwrap();
            assert_eq!(page["package_findings_total"], 10);
            assert_eq!(page["package_findings_truncated"], true);
            assert_eq!(page["total"], 3);
            assert_eq!(page["returned"], 1);
            assert_eq!(page["next_offset"], 1);
        }
    }

    #[test]
    fn recovered_rows_invalidate_offsets_even_for_the_same_bytes() {
        let partial = json!({
            "source_findings": ["a", "b"],
            "payload": {"retryable": true},
        });
        let request: Request = serde_json::from_value(json!({
            "package_path": "fixture", "section": "findings", "offset": 1,
            "report_id": report_id(Package::Cargo, "same", &partial).unwrap(),
        }))
        .unwrap();
        let mut recovered = json!({
            "source_findings": ["new", "a", "b"],
            "payload": {"retryable": false},
        });
        recovered["report_id"] = report_id(Package::Cargo, "same", &recovered)
            .unwrap()
            .into();
        let error = report_view(&recovered, &request, Package::Cargo).unwrap_err();
        assert!(error.contains("restart from the summary"));
    }
}
