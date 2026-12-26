//! Compact interpretation of a scan. Trust in bytes and the threat verdict are
//! independent: even an exact reference match cannot clear a detection.

use crate::mcp_server::provenance::ReleaseCatalog;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Quick,
    Triage,
    Deep,
    Forensic,
}

impl Profile {
    pub(super) fn sections(self) -> &'static [&'static str] {
        match self {
            Self::Quick => &[],
            Self::Triage => &["threats"],
            Self::Deep => &[
                "enhanced_threats",
                "dependencies",
                "behavioral",
                "yara_indicators",
            ],
            Self::Forensic => &super::sections::ANALYSES,
        }
    }
}

fn explain(rule: &str, metadata: &Value) -> String {
    if let Some(reason) = metadata.get("evidence_reason").and_then(Value::as_str) {
        return reason.to_owned();
    }
    match rule {
        "network_communication" => "Network strings also occur in ordinary API clients. A static match does not establish a connection.".into(),
        "crypto_operations" => "Cryptographic constants also occur in TLS and signature libraries.".into(),
        _ => metadata.get("description").and_then(Value::as_str).unwrap_or("Inspect the matching rule and offsets.").to_owned(),
    }
}

/// Keep offsets to let callers check the evidence, without repeating matched
/// strings, rule tags and recommendations from each engine in every profile.
pub(super) fn findings(report: &Value) -> Value {
    let rules = report["matches"].as_array().map_or(&[][..], Vec::as_slice);
    let evidence = report["evidence"].as_array().map_or(&[][..], Vec::as_slice);
    let mut ranked: Vec<_> = rules.iter().collect();
    ranked.sort_by_key(|rule| match rule["metadata"]["severity"].as_str() {
        Some("critical") => 0,
        Some("high") => 1,
        Some("medium") => 2,
        _ => 3,
    });
    let rows: Vec<_> = ranked
        .into_iter()
        .take(6)
        .map(|rule| {
            let id = &rule["rule_identifier"];
            let metadata = &rule["metadata"];
            let hit = evidence.iter().find(|row| row["rule_identifier"] == *id);
            json!({
                "rule": id, "severity": metadata["severity"],
                "strength": metadata["evidence_strength"],
                "reason": explain(id.as_str().unwrap_or_default(), metadata),
                "matches": hit.map(|r| &r["strings_total"]),
                "first_offset": hit.and_then(|r| r.get("first_offset")),
            })
        })
        .collect();
    json!({
        "threat_level": report["threat_level"],
        "rules_evaluated": report["scan_stats"]["rules_evaluated"],
        "bytes_scanned": report["scan_stats"]["file_size_scanned"],
        "matched_rules": rules.len(), "findings": rows,
        "engine_error": report.pointer("/enhanced_analysis/error"),
        "engine_level": report.pointer("/enhanced_analysis/engine_threat_level"),
        "engine_matched_rules": report.pointer("/enhanced_analysis/engine_matches")
            .and_then(Value::as_array).map(Vec::len),
        "engine_merged": report.pointer("/enhanced_analysis/engine_merged"),
        "engine_note": report.pointer("/enhanced_analysis/engine_note"),
    })
}

fn trust_summary(value: &Value, catalog: &ReleaseCatalog, expected: Option<&str>) -> Value {
    let sha = value["sha256"].as_str().unwrap_or_default();
    let release = catalog.lookup(sha);
    let expected_match = expected.map(|digest| digest.eq_ignore_ascii_case(sha));
    let signature = value.get("signature").unwrap_or(&value["signatures"]);
    let mut trust = json!({
        "publisher": signature["signer"],
        "signature_status": signature["verification_status"],
        "expected_sha256_match": expected_match,
        "release_status": if release.is_some() { "matched" } else if catalog.is_empty() { "not_checked" } else { "no_catalog_match" },
        "release": release,
    });
    if let Some(release) = trust.get_mut("release").and_then(Value::as_object_mut) {
        release.remove("sha256");
    }
    trust
}

fn signature_failed(status: &Value) -> bool {
    status.as_str().is_some_and(|s| {
        s == "Invalid"
            || s.starts_with("Malformed:")
            || s.contains("verification failed")
            || s.starts_with("Detached signature present, not verified (gpg: BAD signature")
            || s.starts_with("Code signature load command present but codesign could not read it")
    })
}

fn review_reasons(value: &Value, trust: &Value) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if trust["expected_sha256_match"] == false {
        reasons.push("The file differs from the supplied SHA-256.");
    }
    if signature_failed(&trust["signature_status"]) {
        reasons.push("Signature verification failed.");
    }
    if value["entropy"]["likely_packed"] == true || value["entropy"]["likely_encrypted"] == true {
        reasons.push("Packing or unexplained high entropy warrants inspection.");
    }
    if value
        .pointer("/behavioral/suspicious_behaviors/count")
        .or_else(|| value.pointer("/behavioral/suspicious_behaviors_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
        > 0
    {
        reasons.push("Behavioral analysis identified suspicious patterns.");
    }
    reasons
}

fn rule_status(value: &Value) -> (Option<&str>, bool, bool) {
    let reports = [value.get("threats"), value.get("enhanced_threats")];
    let results = || reports.iter().copied().flatten();
    let level = results()
        .filter_map(|v| v["threat_level"].as_str())
        .max_by_key(|level| match *level {
            "Critical" => 3,
            "Malicious" => 2,
            "Suspicious" => 1,
            _ => 0,
        });
    let incomplete = value.get("errors").is_some()
        || results().any(|v| {
            v["engine_error"].is_string()
                || v["rules_evaluated"].as_u64() == Some(0)
                || v["bytes_scanned"]
                    .as_u64()
                    .zip(value["size"].as_u64())
                    .is_some_and(|(scanned, size)| scanned < size)
        });
    let unconfirmed = results().any(|v| {
        v["engine_merged"] == false && v["engine_matched_rules"].as_u64().unwrap_or(0) > 0
    });
    (level, incomplete, unconfirmed)
}

fn assess(
    value: &Value,
    trust: &Value,
    level: Option<&str>,
    incomplete: bool,
    unconfirmed: bool,
) -> Value {
    let mut reasons = review_reasons(value, trust);
    let needs_review = !reasons.is_empty();
    let missing_bundle = trust["signature_status"] == crate::signature::MACOS_BUNDLE_UNAVAILABLE;
    if missing_bundle {
        reasons.push("Verify the original app bundle to check its signature and sealed resources.");
    }
    if incomplete {
        reasons.push("Some requested checks failed or had incomplete coverage.");
    }
    let (verdict, confidence) = match level {
        Some("Critical" | "Malicious" | "Suspicious") => {
            reasons.push("Threat rules require review. Inspect the matched evidence.");
            ("review", "medium")
        }
        _ if needs_review => ("review", "medium"),
        _ if incomplete || missing_bundle => ("incomplete", "low"),
        Some("Clean") if unconfirmed => {
            reasons.push("Additional engine matches lack corroboration. Review engine_note and the raw evidence.");
            ("no_significant_findings", "medium")
        }
        Some("Clean")
            if trust["release_status"] == "matched" && trust["signature_status"] == "Valid" =>
        {
            reasons.push("Signature verified, release bytes matched the operator catalog and threat rules rated the file clean.");
            ("likely_benign", "high")
        }
        Some("Clean") => {
            reasons.push("The evaluated rules reported no significant threat.");
            ("no_significant_findings", "medium")
        }
        _ => {
            reasons.push("Threat rules were not evaluated. Use profile triage for a rule scan.");
            ("unassessed", "low")
        }
    };
    json!({"verdict": verdict, "confidence": confidence, "reasons": reasons})
}

pub(super) fn include_section(
    value: &mut Value,
    profile: Profile,
    name: &'static str,
    section: &Value,
) {
    if profile == Profile::Forensic {
        if let Some(notes) = value.get_mut("notes").and_then(Value::as_object_mut) {
            notes.remove(name);
        }
        if let Some(out) = value.as_object_mut() {
            super::sections::add_headline(out, name, section);
        }
    }
    if matches!(name, "threats" | "enhanced_threats") {
        value[name] = findings(section);
    } else {
        let summary = super::sections::summarize(name, section);
        if profile == Profile::Forensic && value.get(name).is_some() {
            value["section_counts"][name] = super::counts_only(&summary);
        } else if profile == Profile::Forensic {
            value[name] = super::counts_only(&summary);
        } else {
            value[name] = summary;
        }
    }
}

/// Bind inherited overview links and profile evidence to the same sample.
fn bind_queries(value: &mut Value) {
    let Some(digest) = value.get("sha256").cloned() else {
        return;
    };
    if let Some(steps) = value.get_mut("next_steps").and_then(Value::as_array_mut) {
        for step in steps
            .iter_mut()
            .filter(|step| step["tool"] == "query_analysis")
        {
            step["arguments"]["expected_sha256"] = digest.clone();
        }
    }
}

fn suggest_evidence(value: &mut Value, unconfirmed: bool) {
    // Keep evidence reachable when the other engine's result differs from
    // the merged rating. No sample-controlled text becomes a tool argument.
    let section = if value.get("enhanced_threats").is_some() {
        "enhanced_threats"
    } else {
        "threats"
    };
    let has_evidence = value[section]["matched_rules"].as_u64().unwrap_or(0) > 0;
    if has_evidence || unconfirmed {
        let step = json!({
            "tool": "query_analysis",
            "arguments": {
                "file_path": value["file_path"], "section": section,
                "list": if unconfirmed { "engine_evidence" } else { "evidence" },
                "detail": true, "limit": 3
            },
            "gives": "rule identifiers, matching strings and byte offsets"
        });
        if let Some(steps) = value.get_mut("next_steps").and_then(Value::as_array_mut) {
            steps.insert(0, step);
        }
    }
}

pub(super) fn enrich(value: &mut Value, catalog: &ReleaseCatalog, expected: Option<&str>) {
    let trust = trust_summary(value, catalog, expected);
    let (level, incomplete, unconfirmed) = rule_status(value);
    value["assessment"] = assess(value, &trust, level, incomplete, unconfirmed);
    suggest_evidence(value, unconfirmed);
    bind_queries(value);
    value["trust"] = trust;
    if value.get("identity").is_none() {
        value["identity"] = json!({
            "format": value["format"]["format"],
            "architecture": value["format"]["architecture"],
            "compiler_hint": value["format"]["compiler"],
            "source": "format_metadata",
        });
    }
}

/// Preserve identity and the assessment at the minimum budget. Leave named
/// section drill-downs available even when samples no longer fit.
pub(super) fn fit_profile(value: &mut Value, budget: usize) {
    if value.get("profile").is_none() {
        return;
    }
    let fits = |v: &Value| v.to_string().len() + 180 <= budget;
    if fits(value) {
        return;
    }
    let mut omitted = Vec::new();
    for name in [
        "next_steps",
        "available_sections",
        "not_applicable",
        "format_details",
        "section_counts",
        "interesting_strings",
        "counts",
        "format",
    ]
    .into_iter()
    .chain(super::sections::ANALYSES)
    {
        if matches!(name, "threats" | "enhanced_threats" | "entropy") {
            continue;
        }
        if let Some(map) = value.as_object_mut() {
            if map.remove(name).is_some() {
                omitted.push(name);
            }
        }
        value["profile_note"] = json!({"omitted_for_budget": omitted, "retry": "Raise max_output_bytes or ask for a section directly."});
        if fits(value) {
            return;
        }
    }
    // Heavy reports can have several long explanations. Keep the counts,
    // severity, engine status and any warnings even at the smallest budget.
    for name in ["threats", "enhanced_threats"] {
        if let Some(rows) = value
            .get_mut(name)
            .and_then(|v| v.get_mut("findings"))
            .and_then(Value::as_array_mut)
        {
            rows.truncate(1);
            value["profile_note"]["findings_shortened"] = true.into();
        }
        if fits(value) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_match_requires_independent_corroboration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.json");
        let sha = "a".repeat(64);
        std::fs::write(
            &path,
            json!([{"repository":"org/tool", "tag":"v1",
            "asset":"tool", "asset_sha256":sha, "sha256":sha}])
            .to_string(),
        )
        .unwrap();
        let catalog = ReleaseCatalog::load(&path).unwrap();
        let mut value = json!({"sha256":sha, "signature":{"verification_status":"Valid"},
            "threats":{"threat_level":"Clean"}, "next_steps":[]});
        enrich(&mut value, &catalog, Some(&sha));
        assert_eq!(value["assessment"]["verdict"], "likely_benign");
        assert_eq!(value["trust"]["expected_sha256_match"], true);
        value["enhanced_threats"] = json!({"threat_level":"Clean",
            "engine_merged":false, "engine_matched_rules":3});
        enrich(&mut value, &catalog, None);
        assert_eq!(value["assessment"]["confidence"], "medium");
        assert_eq!(
            value["next_steps"][0]["arguments"]["list"],
            "engine_evidence"
        );
        value["entropy"] = json!({"likely_encrypted":true});
        value["behavioral"] = json!({"suspicious_behaviors_count":1});
        enrich(&mut value, &catalog, None);
        assert_eq!(value["assessment"]["verdict"], "review");
        assert_eq!(value["assessment"]["reasons"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn compact_reports_keep_the_strongest_evidence_and_both_engine_counts() {
        let summary = findings(&json!({
            "matches": [
                {"rule_identifier":"low", "metadata":{"severity":"low","description":"x".repeat(4096)}},
                {"rule_identifier":"crypto_operations", "metadata":{"severity":"medium"}},
                {"rule_identifier":"important", "metadata":{"severity":"critical","evidence_reason":"confirmed"}}
            ],
            "evidence": [{"rule_identifier":"important","strings_total":3,"first_offset":123,"strings":[{"offset":350}]}],
            "threat_level":"Critical"
        }));
        let mut report = json!({"profile":"forensic","threats":summary,"enhanced_threats":summary});
        fit_profile(&mut report, 2048);
        assert!(report.to_string().len() <= 2048);
        assert_eq!(report["profile_note"]["findings_shortened"], true);
        for name in ["threats", "enhanced_threats"] {
            let engine = &report[name];
            assert_eq!(engine["matched_rules"], 3);
            assert_eq!(engine["threat_level"], "Critical");
            assert_eq!(engine["findings"].as_array().unwrap().len(), 1);
            assert_eq!(engine["findings"][0]["reason"], "confirmed");
            assert_eq!(engine["findings"][0]["first_offset"], 123);
        }
    }

    #[test]
    fn review_forensic_retains_late_entropy_flags_before_compaction() {
        for (packed, encrypted) in [(true, false), (false, true), (false, false)] {
            let mut report = json!({"profile":"forensic","threats":{"threat_level":"Clean"},
                                    "notes":{"entropy":"skipped: large file"}});
            let raw = json!({"overall_entropy":7.9,"packed_indicators":{"likely_packed":packed},
                           "encryption_indicators":{"likely_encrypted":encrypted},"sections":[{}]});
            include_section(&mut report, Profile::Forensic, "entropy", &raw);
            enrich(&mut report, &ReleaseCatalog::default(), None);
            fit_profile(&mut report, 4000);
            assert_eq!(
                report["assessment"]["verdict"],
                if packed || encrypted {
                    "review"
                } else {
                    "no_significant_findings"
                }
            );
            assert_eq!(report["entropy"]["overall"], 7.9);
            assert_eq!(report["entropy"]["likely_packed"], packed);
            assert_eq!(report["entropy"]["likely_encrypted"], encrypted);
            assert!(report["notes"]["entropy"].is_null());
        }
    }

    #[test]
    fn review_forensic_recovers_identity_and_highlights_skipped_by_the_overview() {
        let mut report = json!({"profile":"forensic"});
        include_section(
            &mut report,
            Profile::Forensic,
            "binary_info",
            &json!({"build":{"product":"demo"}}),
        );
        include_section(
            &mut report,
            Profile::Forensic,
            "strings",
            &json!({"highlights":[{"value":"demo"}]}),
        );
        enrich(&mut report, &ReleaseCatalog::default(), None);
        assert_eq!(report["identity"]["product"], "demo");
        assert_eq!(report["interesting_strings"][0]["value"], "demo");
    }

    #[test]
    fn review_bad_gpg_signature_overrides_clean_rules() {
        let mut value = json!({"signature":{"verification_status":
            "Detached signature present, not verified (gpg: BAD signature from someone)"},
            "threats":{"threat_level":"Clean"}});
        enrich(&mut value, &ReleaseCatalog::default(), None);
        assert_eq!(value["assessment"]["verdict"], "review");
    }

    #[test]
    fn missing_bundle_context_cannot_clear_a_sample_or_claim_tampering() {
        let trust = json!({
            "signature_status": crate::signature::MACOS_BUNDLE_UNAVAILABLE,
            "release_status": "matched"
        });
        let assessment = assess(&json!({}), &trust, Some("Clean"), false, false);
        assert_eq!(assessment["verdict"], "incomplete");
        assert!(assessment["reasons"][0]
            .as_str()
            .unwrap()
            .contains("app bundle"));
        let warning = assess(&json!({}), &trust, Some("Suspicious"), false, false);
        assert_eq!(warning["verdict"], "review");
    }

    #[test]
    fn review_damaged_signature_overrides_clean_rules() {
        let mut value = json!({"signature":{"verification_status":
            "Code signature load command present but codesign could not read it (damaged or stripped signature)"},
            "threats":{"threat_level":"Clean"}});
        enrich(&mut value, &ReleaseCatalog::default(), None);
        assert_eq!(value["assessment"]["verdict"], "review");
    }

    #[test]
    fn partial_coverage_and_conflicting_reports_remain_visible() {
        let catalog = ReleaseCatalog::default();
        let mut result = json!({"size": 100, "enhanced_threats": {
            "threat_level": "Clean", "rules_evaluated": 13, "bytes_scanned": 75
        }});
        enrich(&mut result, &catalog, None);
        assert_eq!(result["assessment"]["verdict"], "incomplete");
        result["threats"] = json!({"threat_level":"Suspicious"});
        enrich(&mut result, &catalog, None);
        assert_eq!(result["assessment"]["verdict"], "review");
        let mut invalid =
            json!({"signature": {"verification_status":"Present, verification failed (test)"}});
        enrich(&mut invalid, &catalog, None);
        assert_eq!(invalid["assessment"]["verdict"], "review");
    }

    #[test]
    fn a_hash_or_signature_alone_cannot_clear_a_sample() {
        let mut result =
            json!({"sha256": "a".repeat(64), "signature":{"verification_status":"Valid"}});
        let catalog = ReleaseCatalog::default();
        enrich(&mut result, &catalog, Some(&"a".repeat(64)));
        assert_eq!(result["assessment"]["verdict"], "unassessed");
        result["threats"] = json!({"threat_level":"Clean"});
        enrich(&mut result, &catalog, Some(&"b".repeat(64)));
        assert_eq!(result["assessment"]["verdict"], "review");
        result["threats"]["threat_level"] = "Critical".into();
        enrich(&mut result, &catalog, None);
        assert_eq!(result["assessment"]["verdict"], "review");
    }
}
