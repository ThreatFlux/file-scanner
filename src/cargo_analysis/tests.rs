use super::*;
use flate2::{write::GzEncoder, Compression};

const MAIN: &str = "[package]\nname='demo'\nversion='1.0.0'\n";

const MIXED_SOURCES_LOCK: &str = concat!(
    "version=4\n",
    "[[package]]\nname='demo'\nversion='1.0.0'\n",
    "[[package]]\nname='mio'\nversion='0.8.10'\n",
    "source='registry+https://github.com/rust-lang/crates.io-index'\n",
    "[[package]]\nname='mio'\nversion='0.8.8'\n",
    "source='registry+https://github.com/rust-lang/crates.io-index.invalid'\n",
    "[[package]]\nname='h2'\nversion='0.4.1'\n",
    "source='git+https://example.invalid/h2'\n",
);

fn analyze(entries: &[(&str, &str)]) -> Result<CargoAnalysis> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(
            &mut header,
            format!("demo-1.0.0/{path}"),
            content.as_bytes(),
        )?;
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("renamed.bin");
    std::fs::write(&path, tar.into_inner()?.finish()?)?;
    analyze_cargo_package(&path)
}

#[test]
fn reports_compile_time_targets_pins_and_typos() -> Result<()> {
    let manifest = format!("{MAIN}build='./tools/custom'\n[lib]\nproc-macro=true\n[build-dependencies]\nclient={{ package='h2', version='=0.4.1' }}\n[target.'cfg(unix)'.dependencies]\ntokoi='*'\nmio='0.8.10'\n");
    let report = analyze(&[
        ("Cargo.toml", &manifest),
        ("Cargo.toml.orig", &manifest),
        (
            "tools/custom",
            "// Command::new()\nfn main() { Command::new(\"cc\"); }",
        ),
        ("src/lib.rs", "fn f(){ std::env::var(\"GITHUB_TOKEN\"); }"),
    ])?;
    assert_eq!(report.build_script.as_deref(), Some("tools/custom"));
    assert!(report.proc_macro);
    assert!(report.original_manifest.unwrap().proc_macro);
    assert!(report
        .dependencies
        .iter()
        .any(|d| d.possible_typo_of == Some("tokio")));
    assert_eq!(report.vulnerabilities.len(), 1);
    assert_eq!(report.vulnerabilities[0].id, "RUSTSEC-2024-0003");
    assert!(report
        .source_findings
        .iter()
        .any(|f| f.category == "process-exec" && f.line == 2));
    assert!(report
        .source_findings
        .iter()
        .any(|f| f.category == "credential-access"));
    assert!(report
        .payload
        .files
        .iter()
        .any(|f| f.path.ends_with("/tools/custom")));
    Ok(())
}

#[test]
fn separates_forged_registry_and_source_entries() -> Result<()> {
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("Cargo.lock", MIXED_SOURCES_LOCK),
        ("build.rs", "fn main(){}"),
    ])?;
    assert_eq!(report.build_script.as_deref(), Some("build.rs"));
    assert_eq!(report.locked_packages.len(), 4);
    assert_eq!(report.vulnerabilities.len(), 1);
    assert_eq!(report.vulnerabilities[0].id, "RUSTSEC-2024-0019");
    let forged = MIXED_SOURCES_LOCK.replace("demo", "unrelated");
    let report = analyze(&[("Cargo.toml", MAIN), ("Cargo.lock", &forged)])?;
    assert!(!report.complete);
    assert!(report
        .notes
        .iter()
        .any(|n| n.contains("matching local package")));
    Ok(())
}

#[test]
fn refuses_missing_invalid_and_oversized_manifests() {
    assert!(analyze(&[("src/lib.rs", "")]).is_err());
    assert!(analyze(&[("Cargo.toml", "broken[")]).is_err());
    let oversized = format!("{MAIN}#{}", "x".repeat(package_scan::MAX_MANIFEST_BYTES));
    assert!(analyze(&[("Cargo.toml", &oversized)]).is_err());
}

#[test]
fn disabled_scripts_and_incomplete_coverage_are_explicit() -> Result<()> {
    let manifest = format!("{MAIN}build=false\n");
    let oversized = "x".repeat(package_scan::MAX_FILE_BYTES + 1);
    let report = analyze(&[
        ("Cargo.toml", &manifest),
        ("build.rs", "fn main() {}"),
        ("src/lib.rs", &oversized),
        ("Cargo.lock", "invalid"),
    ])?;
    assert!(report.build_script.is_none());
    assert!(!report.complete);
    assert_eq!(report.input.files_partial, 1);
    assert!(report.payload.skipped_files > 0);
    assert!(!report
        .payload
        .files
        .iter()
        .any(|f| f.path.ends_with("/src/lib.rs")));
    Ok(())
}

#[test]
fn scans_empty_members_and_metadata_names() -> Result<()> {
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        (".DS_Store", "ordinary bytes"),
        ("src/empty.rs", ""),
    ])?;
    assert_eq!(report.payload.files.len(), 3);
    for (name, size) in [(".DS_Store", 14), ("src/empty.rs", 0)] {
        let path = format!("demo-1.0.0/{name}");
        let file = report
            .payload
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(file.size, size);
        assert_eq!(file.hashes.sha256.len(), 64);
    }
    Ok(())
}

#[test]
fn special_entries_are_not_silently_ignored() -> Result<()> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(MAIN.len() as u64);
    tar.append_data(&mut header, "demo-1.0.0/Cargo.toml", MAIN.as_bytes())?;
    header.set_entry_type(tar::EntryType::Fifo);
    header.set_size(0);
    tar.append_data(&mut header, "demo-1.0.0/pipe", std::io::empty())?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("demo.crate");
    std::fs::write(&path, tar.into_inner()?.finish()?)?;
    let error = analyze_cargo_package(&path).unwrap_err();
    assert!(format!("{error:#}").contains("Unsupported special entry"));
    Ok(())
}

#[test]
fn incomplete_metadata_is_never_low_risk() -> Result<()> {
    let bad_types = format!("{MAIN}build=1\n[lib]\nproc-macro='invalid'\n[dependencies]\nh2={{ package=false, version='=0.4.1' }}\n");
    for entries in [
        vec![("Cargo.toml", MAIN), ("Cargo.lock", "broken [")],
        vec![("Cargo.toml", bad_types.as_str())],
        vec![("Cargo.toml", MAIN), ("Cargo.toml.orig", "package=1")],
    ] {
        let report = analyze(&entries)?;
        assert!(!report.complete);
        assert_ne!(report.risk_level, "low");
        assert!(report.vulnerabilities.is_empty());
    }
    Ok(())
}

#[test]
fn normalizes_build_paths_without_hiding_escapes() -> Result<()> {
    let manifest = format!("{MAIN}build='././tools/../compile'\n");
    let report = analyze(&[
        ("Cargo.toml", &manifest),
        ("compile", "fn main() { reqwest::get(url); }"),
    ])?;
    assert_eq!(report.build_script.as_deref(), Some("compile"));
    assert!(report
        .source_findings
        .iter()
        .any(|f| f.category == "network" && f.severity == "High"));
    let escape = format!("{MAIN}build='../compile'\n");
    let report = analyze(&[("Cargo.toml", &escape), ("compile", "fn main() {}")])?;
    assert!(!report.complete);
    assert_ne!(report.risk_level, "low");
    assert!(report
        .notes
        .iter()
        .any(|n| n.contains("outside the package")));
    Ok(())
}

#[test]
fn inspects_extensionless_library_paths_with_the_target_severity() -> Result<()> {
    for (macros, severity) in [(true, "High"), (false, "Low")] {
        let manifest = format!("{MAIN}[lib]\nproc-macro={macros}\npath='./src/../entry'\n");
        let report = analyze(&[
            ("Cargo.toml", &manifest),
            ("entry", "fn request(){ reqwest::get(url); }"),
        ])?;
        assert!(report
            .source_findings
            .iter()
            .any(|finding| finding.file == "demo-1.0.0/entry"
                && finding.category == "network"
                && finding.severity == severity));
    }
    Ok(())
}

#[test]
fn compares_normalized_proc_macro_targets_across_manifests() -> Result<()> {
    let manifest = format!("{MAIN}[lib]\nproc-macro=true\npath='entry'\n");
    for (target, mismatch) in [("./entry", false), ("other", true)] {
        let original = manifest.replace("'entry'", &format!("'{target}'"));
        let report = analyze(&[
            ("Cargo.toml", &manifest),
            ("Cargo.toml.orig", &original),
            ("entry", "fn expand() {}"),
            ("other", "fn expand() {}"),
        ])?;
        assert_eq!(
            report
                .notes
                .iter()
                .any(|n| n.contains("compile-time targets")),
            mismatch
        );
        if mismatch {
            assert!(!report.complete);
        }
    }
    Ok(())
}

#[test]
fn invalid_or_unreadable_library_targets_leave_coverage_incomplete() -> Result<()> {
    for declaration in [
        "",
        "path='missing'",
        "path=''",
        "path=42",
        "path='../outside'",
    ] {
        let manifest = format!("{MAIN}[lib]\nproc-macro=true\n{declaration}\n");
        let report = analyze(&[("Cargo.toml", &manifest)])?;
        assert!(!report.complete);
        assert_ne!(report.risk_level, "low");
        assert!(report
            .notes
            .iter()
            .any(|n| n.contains("library") || n.contains("[lib].path")));
    }
    Ok(())
}
