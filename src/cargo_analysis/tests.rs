mod sources;

use super::*;
use flate2::{write::GzEncoder, Compression};

const MAIN: &str = "[package]\nname='demo'\nversion='1.0.0'\n";
const NETWORK: &str = "pub fn run() { std::net::TcpStream::connect(addr); }";

fn assert_network(report: &CargoAnalysis, path: &str, severity: &str) {
    let file = format!("demo-1.0.0/{path}");
    let hit = report
        .source_findings
        .iter()
        .find(|f| f.file == file && f.category == "network");
    assert_eq!(hit.map(|f| f.severity.as_str()), Some(severity), "{file}");
}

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
    let report = analyze(&[("Cargo.toml", &manifest), ("compile", NETWORK)])?;
    assert_eq!(report.build_script.as_deref(), Some("compile"));
    assert_network(&report, "compile", "High");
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
        let report = analyze(&[("Cargo.toml", &manifest), ("entry", NETWORK)])?;
        assert_network(&report, "entry", severity);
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

#[test]
fn deeply_nested_manifests_are_rejected_on_a_small_stack() {
    let header = vec!["b"; 77].join(".");
    let key = vec!["a"; 78].join(".");
    let nested = move |levels: usize| {
        format!(
            "{MAIN}[package.metadata.{header}]\n{key} = {}1{}\n",
            format!("{{ {key} = ").repeat(levels),
            " }".repeat(levels)
        )
    };
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            for levels in [0, 30, 77] {
                assert!(parse(Some(nested(levels).as_bytes())).is_none(), "{levels}");
            }
            let error = analyze(&[("Cargo.toml", &nested(30))]).unwrap_err();
            assert!(error.to_string().contains("invalid Cargo.toml"), "{error}");
        })
        .unwrap()
        .join()
        .unwrap();
    // Ordinary nesting is read.
    let manifest = format!("{MAIN}[package.metadata.a.b.c.d]\ne=[[1],[{{f=1}}]]\n");
    assert!(parse(Some(manifest.as_bytes())).is_some());
}

#[test]
fn long_paths_do_not_multiply_in_the_report() -> Result<()> {
    const SOURCE: &str = "fn a(){Command::new(\"a\");reqwest::get();dlopen(\"a\");let a=\"GITHUB_TOKEN\";let b=\"cargo:rustc-flags\";}\n";
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut add = |path: &str, content: &str| -> Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        Ok(tar.append_data(&mut header, path, content.as_bytes())?)
    };
    add("demo-1.0.0/Cargo.toml", MAIN)?;
    for number in 0..200 {
        let name = "n".repeat(20_000);
        add(&format!("demo-1.0.0/{number:03}{name}.rs"), SOURCE)?;
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("demo.crate");
    std::fs::write(&path, tar.into_inner()?.finish()?)?;
    let report = analyze_cargo_package(&path)?;
    assert!(report
        .source_findings
        .iter()
        .all(|finding| finding.file.len() < 600));
    assert_eq!(report.source_findings.len(), MAX_FINDINGS);
    assert_eq!(report.findings_returned, MAX_FINDINGS);
    assert_eq!(report.findings_total, 1000);
    assert!(report.findings_truncated);
    let size = serde_json::to_vec(&report)?.len();
    assert!(size < 2 << 20, "{size}");
    Ok(())
}

#[test]
fn skipped_content_is_not_counted_as_scanned() -> Result<()> {
    let oversized = "x".repeat(package_scan::MAX_FILE_BYTES + 1);
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("src/lib.rs", &oversized),
        ("data.bin", &oversized),
    ])?;
    // The start of the Rust file is read as source. The other is not used.
    assert_eq!(report.input.files_scanned, 1);
    assert_eq!(report.input.bytes_scanned, MAIN.len());
    assert_eq!(report.input.files_partial, 1);
    assert_eq!(report.input.files_skipped, 1);
    assert_eq!(report.payload.skipped_files, 2);
    assert!(!report.complete);
    Ok(())
}

#[test]
fn rust_comments_are_listed_without_raising_the_risk() -> Result<()> {
    let build = "fn main() {} /* reqwest::get(url); */\nlet a = 1; // GITHUB_TOKEN\n";
    let lock = "version=4\n[[package]]\nname='demo'\nversion='1.0.0'\n";
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("Cargo.lock", lock),
        ("build.rs", build),
    ])?;
    assert_eq!(report.source_findings.len(), 2);
    assert!(report.source_findings.iter().all(|f| f.in_comment));
    assert_eq!(report.risk_level, "low");
    // The text in a string is not a comment, and code behind one counts.
    let build = "fn main() { let a = \"/*\"; reqwest::get(url); } // reqwest::get(url)\n";
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("Cargo.lock", lock),
        ("build.rs", build),
    ])?;
    assert!(!report.source_findings[0].in_comment);
    assert_eq!(report.risk_level, "high");
    Ok(())
}

#[test]
fn modules_of_the_build_script_have_its_severity() -> Result<()> {
    for (build, helper) in [
        ("mod helper; fn main() { helper::run(); }", "helper.rs"),
        ("mod helper; fn main() { helper::run(); }", "helper/mod.rs"),
        ("#[path = \"build/x.rs\"] mod helper;", "build/x.rs"),
        ("include!(\"build/gen.in\");", "build/gen.in"),
    ] {
        let report = analyze(&[("Cargo.toml", MAIN), ("build.rs", build), (helper, NETWORK)])?;
        assert_network(&report, helper, "High");
        assert_eq!(report.risk_level, "high", "{helper}");
    }
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", "mod helper;"),
        ("helper.rs", "mod inner;"),
        ("helper/inner.rs", NETWORK),
        ("src/net.rs", NETWORK),
    ])?;
    assert_network(&report, "helper/inner.rs", "High");
    assert_network(&report, "src/net.rs", "Low");
    Ok(())
}

#[test]
fn inline_build_modules_resolve_in_their_own_scopes() -> Result<()> {
    let build = "mod outer { pub mod helper; } mod a { mod b { pub mod helper; } }";
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", build),
        ("outer/helper.rs", NETWORK),
        ("a/b/helper.rs", NETWORK),
        ("helper.rs", NETWORK),
    ])?;
    assert_network(&report, "outer/helper.rs", "High");
    assert_network(&report, "a/b/helper.rs", "High");
    assert_network(&report, "helper.rs", "Low");
    assert_eq!(report.risk_level, "high");
    Ok(())
}

#[test]
fn module_examples_do_not_promote_runtime_findings() -> Result<()> {
    let build = "/* mod helper; */\nfn main(){ let _ = \"mod helper;\"; } // mod helper;";
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", build),
        ("helper.rs", NETWORK),
    ])?;
    assert_network(&report, "helper.rs", "Low");
    Ok(())
}

#[test]
fn proc_macro_examples_stay_runtime_only() -> Result<()> {
    let manifest = format!("{MAIN}[lib]\nproc-macro=true\n");
    for (source, severity, risk) in [("fn f() {}", "Low", "low"), ("mod active;", "High", "high")] {
        let report = analyze(&[
            ("Cargo.toml", &manifest),
            ("src/lib.rs", source),
            ("src/active.rs", NETWORK),
            ("examples/client.rs", NETWORK),
        ])?;
        assert_network(&report, "examples/client.rs", "Low");
        assert_network(&report, "src/active.rs", severity);
        assert_eq!(report.risk_level, risk);
    }
    Ok(())
}

#[test]
fn follows_non_rs_files_in_proc_macro_libraries() -> Result<()> {
    let manifest = format!("{MAIN}[lib]\nproc-macro=true\n");
    for source in [
        "include!(\"macro.in\");",
        "#[path = \"macro.in\"] mod helper;",
        "#[r#path = \"macro.in\"] mod helper;",
    ] {
        let report = analyze(&[
            ("Cargo.toml", &manifest),
            ("src/lib.rs", source),
            ("src/macro.in", NETWORK),
        ])?;
        assert_network(&report, "src/macro.in", "High");
        assert_eq!(report.risk_level, "high");
    }
    Ok(())
}

#[test]
fn a_build_script_with_too_many_modules_covers_every_rust_file() -> Result<()> {
    let build: String = (0..3000).map(|n| format!("mod m{n};\n")).collect();
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", &build),
        ("src/net.rs", NETWORK),
    ])?;
    assert_network(&report, "src/net.rs", "High");
    Ok(())
}

#[test]
fn unsafe_entries_the_loader_does_not_keep_are_counted() -> Result<()> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(MAIN.len() as u64);
    tar.append_data(&mut header, "demo-1.0.0/Cargo.toml", MAIN.as_bytes())?;
    for number in 0..60 {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        tar.append_link(&mut header, format!("demo-1.0.0/l{number}"), "Cargo.toml")?;
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("demo.crate");
    std::fs::write(&path, tar.into_inner()?.finish()?)?;
    let report = analyze_cargo_package(&path)?;
    assert_eq!(report.findings_total, 60);
    assert_eq!(report.findings_returned, 50);
    assert!(report.findings_truncated);
    Ok(())
}

#[test]
fn an_explicit_crates_io_registry_is_not_an_alternative_one() -> Result<()> {
    for (registry, hits) in [
        ("", 1),
        ("registry='crates-io'", 1),
        ("registry='private'", 0),
        (
            "registry-index='sparse+https://index.crates.io.invalid/'",
            0,
        ),
        (
            "registry='crates-io', registry-index='sparse+https://index.crates.io/'",
            0,
        ),
        (
            "registry-index='https://github.com/rust-lang/crates.io-index'",
            1,
        ),
        ("registry-index='sparse+https://index.crates.io/'", 1),
        ("registry='crates_io'", 0),
        (
            "registry-index='https://github.com/rust-lang/crates.io-index.invalid'",
            0,
        ),
    ] {
        let separator = if registry.is_empty() { "" } else { ", " };
        let manifest =
            format!("{MAIN}[dependencies]\nh2={{ version='=0.4.1'{separator}{registry} }}\n");
        let report = analyze(&[("Cargo.toml", &manifest)])?;
        assert_eq!(report.vulnerabilities.len(), hits, "{registry}");
        if hits != 0 {
            assert_eq!(report.vulnerabilities[0].id, "RUSTSEC-2024-0003");
        }
        let other = report.dependencies[0]
            .concerns
            .contains(&"alternative registry");
        assert_eq!(other, hits == 0, "{registry}");
    }
    Ok(())
}
