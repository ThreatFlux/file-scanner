use super::*;
use std::io::Write;
use tempfile::NamedTempFile;

const CONTROL: &str = "Package: fixture\nVersion: 1.0-1\nArchitecture: amd64\nMaintainer: Test\nDescription: Example\n continued\nDepends: libc6:amd64 (= 2.36-9+deb12u2) | alt,\n base-files (>= 1)\n";

fn append_ar(bytes: &mut Vec<u8>, name: &str, body: &[u8]) {
    let size = body.len();
    writeln!(
        bytes,
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`",
        0, 0, 0, 100644
    )
    .unwrap();
    bytes.extend(body);
    if !size.is_multiple_of(2) {
        bytes.push(b'\n');
    }
}

fn start() -> Vec<u8> {
    let mut bytes = AR_MAGIC.to_vec();
    append_ar(&mut bytes, "debian-binary/", b"2.0\n");
    bytes
}

fn tar(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for &(name, body, mode) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(mode);
        header.set_size(body.len() as u64);
        header.set_cksum();
        builder.append_data(&mut header, name, body).unwrap();
    }
    builder.into_inner().unwrap()
}

fn compress(ext: &str, tar: &[u8]) -> Vec<u8> {
    match ext {
        ".gz" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(tar).unwrap();
            encoder.finish().unwrap()
        }
        ".xz" => {
            let mut encoder =
                lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(0))
                    .unwrap();
            encoder.write_all(tar).unwrap();
            encoder.finish().unwrap()
        }
        ".zst" => zstd::stream::encode_all(tar, 1).unwrap(),
        _ => tar.to_vec(),
    }
}

fn fixture(ext: &str) -> Vec<u8> {
    let mut bytes = start();
    let control = tar(&[
        ("./control", CONTROL.as_bytes(), 0o644),
        ("postinst", b"#!/bin/sh\nexit 0\n", 0o755),
    ]);
    let data = tar(&[
        ("./etc/cron.d/example", b"example", 0o644),
        ("usr/bin/example", b"stub", 0o4755),
    ]);
    append_ar(
        &mut bytes,
        &format!("control.tar{ext}"),
        &compress(ext, &control),
    );
    append_ar(&mut bytes, &format!("data.tar{ext}"), &compress(ext, &data));
    bytes
}

fn save(bytes: &[u8]) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    file
}

#[test]
fn packages_are_identified_by_content_and_both_archives_are_scanned() {
    for ext in ["", ".gz", ".xz", ".zst"] {
        let bytes = fixture(ext);
        assert!(is_deb(&bytes));
        assert_eq!(
            crate::metadata::mime_type_of(&bytes),
            "application/vnd.debian.binary-package"
        );
        assert!(!is_deb(&bytes[..71]));
        let file = save(&bytes);
        let outer = deb_members(file.path()).unwrap();
        assert_eq!(outer.len(), 3);
        assert_eq!(outer[2].0, format!("data.tar{ext}"));
        let report = analyze_deb_package(file.path()).unwrap();
        assert_eq!(report.package, "fixture");
        assert_eq!(report.description.as_deref(), Some("Example continued"));
        assert_eq!(report.dependencies["Depends"].len(), 2);
        assert_eq!(report.maintainer_scripts, ["postinst"]);
        assert_eq!(report.vulnerabilities.len(), 1);
        assert_eq!(report.vulnerabilities[0].cve, "CVE-2023-4911");
        assert_eq!(report.vulnerabilities[0].relationship, "Depends");
        assert_eq!(report.payload.files.len(), 4);
        assert!(report
            .findings
            .iter()
            .any(|f| f.contains("Sensitive system path")));
        assert!(report.findings.iter().any(|f| f.contains("Setuid")));
        assert!(matches!(report.risk_level.as_str(), "high" | "critical"));
    }
}

#[test]
fn rejects_invalid_member_order_truncation_and_unsupported_compression() {
    let mut out_of_order = start();
    append_ar(&mut out_of_order, "data.tar", &tar(&[]));
    assert!(deb_members(save(&out_of_order).path()).is_err());
    let mut bytes = fixture("");
    bytes.pop();
    assert!(deb_members(save(&bytes).path()).is_err());
    let mut bytes = fixture("");
    append_ar(&mut bytes, "data.tar", &tar(&[]));
    assert!(deb_members(save(&bytes).path()).is_err());
    let unsupported = save(&fixture(".bz2"));
    assert!(analyze_deb_package(unsupported.path()).is_err());
    let mut wrong_format = start();
    wrong_format[68] = b'3';
    assert!(!is_deb(&wrong_format));
}

#[test]
fn extra_members_skip_padding_and_prevent_complete_results() {
    let mut bytes = start();
    append_ar(&mut bytes, "_additional", b"odd");
    bytes.extend_from_slice(&fixture("")[72..]);
    let file = save(&bytes);
    let report = analyze_deb_package(file.path()).unwrap();
    assert!(!report.complete);
    assert!(report
        .notes
        .iter()
        .any(|s| s.contains("additional ar members")));
}

#[test]
fn world_writable_directories_are_flagged_except_sticky_scratch_paths() {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, mode) in [
        ("usr/bin", 0o777),
        ("./tmp", 0o1777),
        ("var/tmp", 0o1777),
        ("usr/local/bin", 0o1777),
        ("usr/lib", 0o755),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_path(name).unwrap();
        header.set_mode(mode);
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
    }
    let bytes = builder.into_inner().unwrap();
    let mut scan = Scan::new();
    scan.walk(&bytes[..], "", false).unwrap();
    assert_eq!(
        scan.findings,
        [
            "World-writable directory: data/usr/bin",
            "World-writable directory: data/usr/local/bin",
        ]
    );
}

#[test]
fn escaping_links_unsafe_names_and_oversized_entries_are_not_silent() {
    assert!(!escapes_root("usr/bin/alias", "../lib/target", false));
    assert!(escapes_root("usr/bin/alias", "../../../outside", false));
    assert!(escapes_root("usr/bin/alias", "../target", true));
    let mut scan = Scan::new();
    let mut names = Names::default();
    scan.visit(
        TarItem {
            ordinal: 0,
            path: "../outside".into(),
            kind: tar::EntryType::Regular,
            size: MAX_PAYLOAD_FILE_BYTES as u64 + 1,
            mode: Some(0o644),
            link: None,
            after_end: false,
            reader: &mut std::io::empty(),
        },
        false,
        &mut names,
    )
    .unwrap();
    assert!(scan.findings[0].contains("parent-traversal"));
    assert_eq!(scan.scanner.finish().skipped_files, 1);
}

#[test]
fn debian_advisories_use_release_ranges_and_do_not_resolve_constraints() {
    for (package, version, hit) in [
        ("openssh-server", "1:9.2p1-2+deb12u2", true),
        ("openssh-server", "1:9.2p1-2+deb12u3", false),
        ("openssh-client", "1:9.2p1-2+deb12u2", false),
        ("libc6", "2.31-13+deb11u6", true),
        ("libc6", "2.31-13+deb11u7", false),
        ("liblzma5", "5.6.1-1", true),
        ("liblzma5", "5.6.1+really5.4.5-1", false),
        ("liblzma5", "5.4.1-1+deb12u2", false),
    ] {
        let fields = format!(
            "Package: {package}\nVersion: {version}\nArchitecture: all\nDepends: libc6 (>= 2.36-9)"
        );
        let manifest = control::parse(&fields).unwrap();
        assert_eq!(
            !manifest.advisories(&mut Vec::new()).is_empty(),
            hit,
            "{fields}"
        );
    }
    assert!(control::parse(&format!("{CONTROL}package: duplicated")).is_err());
    assert!(control::parse(&format!("{CONTROL}\nPackage: extra")).is_err());
}

#[test]
fn invalid_source_cannot_hide_a_debian_version_match() {
    for source in [
        "glibc ()",
        "glibc (bad version)",
        "glibc (2.36-9",
        "bad name",
    ] {
        let fields = format!(
            "Package: libc6\nVersion: 2.36-9+deb12u2\nArchitecture: amd64\nSource: {source}"
        );
        let manifest = control::parse(&fields).unwrap();
        let mut notes = Vec::new();
        assert_eq!(manifest.advisories(&mut notes).len(), 1);
        assert!(notes.iter().any(|n| n.contains("Malformed Debian Source")));
    }
}

#[test]
fn pax_target_takes_precedence_over_the_short_link_header() {
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append_pax_extensions([("linkpath", "../../outside".as_bytes())])
        .unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_path("dir/link").unwrap();
    header.set_link_name("safe").unwrap();
    header.set_size(0);
    header.set_cksum();
    builder.append(&header, std::io::empty()).unwrap();
    let bytes = builder.into_inner().unwrap();
    let mut scan = Scan::new();
    scan.walk(&bytes[..], "", false).unwrap();
    assert!(scan
        .findings
        .iter()
        .any(|s| s.contains("outside package root")));
}

fn package(control: &[(&str, &[u8], u32)], data: &[u8]) -> NamedTempFile {
    let mut entries = vec![("control", CONTROL.as_bytes(), 0o644)];
    entries.extend_from_slice(control);
    let mut bytes = start();
    append_ar(&mut bytes, "control.tar", &tar(&entries));
    append_ar(&mut bytes, "data.tar", data);
    save(&bytes)
}

fn link(name: &str, target: &str) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_path(name).unwrap();
    header.set_link_name(target).unwrap();
    header.set_mode(0o777);
    header.set_size(0);
    header.set_cksum();
    header
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    compress(".gz", bytes)
}

#[test]
fn sparse_entries_are_refused() {
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append_pax_extensions([("GNU.sparse.name", "etc/example".as_bytes())])
        .unwrap();
    let mut bytes = builder.into_inner().unwrap();
    bytes.truncate(bytes.len() - 1024);
    bytes.extend(tar(&[("stored", b"example", 0o644)]));
    let error = analyze_deb_package(package(&[], &bytes).path()).unwrap_err();
    assert!(format!("{error:#}").contains("sparse"), "{error:#}");
}

#[test]
fn ordinary_links_and_compressed_documentation_allow_a_complete_report() {
    let changelog = gzip(b"fixture (1.0-1) unstable; urgency=low\n");
    let mut builder = tar::Builder::new(tar(&[(
        "usr/share/doc/fixture/changelog.gz",
        &changelog,
        0o644,
    )]));
    // Continue behind the first entries.
    let mut bytes = std::mem::take(builder.get_mut());
    bytes.truncate(bytes.len() - 1024);
    let mut builder = tar::Builder::new(bytes);
    builder
        .append(&link("usr/lib/libx.so", "libx.so.1"), std::io::empty())
        .unwrap();
    let data = builder.into_inner().unwrap();
    let report = analyze_deb_package(package(&[], &data).path()).unwrap();
    assert!(
        report.complete,
        "{:?} {:?}",
        report.notes, report.payload.notes
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.payload.risk_level, "low");
    assert!(report.notes.is_empty());
    assert_eq!(report.information.len(), 2, "{:?}", report.information);
    let file = report
        .payload
        .files
        .iter()
        .find(|file| file.path.ends_with("changelog.gz"))
        .unwrap();
    assert_eq!(file.decompressed_size, Some(38));

    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append(&link("usr/lib/out", "../../../outside"), std::io::empty())
        .unwrap();
    let data = builder.into_inner().unwrap();
    let report = analyze_deb_package(package(&[], &data).path()).unwrap();
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.contains("outside package root")));
    assert_ne!(report.risk_level, "low");
}

#[test]
fn entries_below_a_symbolic_link_are_flagged() {
    let mut builder = tar::Builder::new(Vec::new());
    builder
        .append(&link("usr/share/here", "../../etc"), std::io::empty())
        .unwrap();
    let mut data = builder.into_inner().unwrap();
    data.truncate(data.len() - 1024);
    data.extend(tar(&[("usr/share/here/file", b"example", 0o644)]));
    let report = analyze_deb_package(package(&[], &data).path()).unwrap();
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.starts_with("Entry stored below a symbolic link")));
}

#[test]
fn an_archive_cut_between_entries_is_not_complete() {
    let mut data = tar(&[("a", b"one", 0o644), ("b", b"two", 0o644)]);
    data.truncate(1024);
    let report = analyze_deb_package(package(&[], &data).path()).unwrap();
    assert!(!report.complete);
    assert_ne!(report.risk_level, "low");
    assert!(report
        .notes
        .iter()
        .any(|note| note.starts_with("data archive") && note.contains("end-of-archive")));
}

#[test]
fn finding_totals_count_the_rows_that_are_not_listed() {
    let names: Vec<String> = (0..MAX_FINDINGS + 7).map(|n| format!("usr/w{n}")).collect();
    let entries: Vec<(&str, &[u8], u32)> = names
        .iter()
        .map(|name| (name.as_str(), &b""[..], 0o666))
        .collect();
    let report = analyze_deb_package(package(&[], &tar(&entries)).path()).unwrap();
    assert_eq!(report.findings.len(), MAX_FINDINGS);
    assert_eq!(report.findings_returned, MAX_FINDINGS);
    assert_eq!(report.findings_total, MAX_FINDINGS + 7);
    assert!(report.findings_truncated);
}

#[test]
fn control_entries_behind_the_end_do_not_replace_the_metadata() {
    let mut control = tar(&[("control", CONTROL.as_bytes(), 0o644)]);
    control.extend(tar(&[("control", b"Package: other\n", 0o644)]));
    let mut bytes = start();
    append_ar(&mut bytes, "control.tar", &control);
    append_ar(&mut bytes, "data.tar", &tar(&[("a", b"x", 0o644)]));
    let report = analyze_deb_package(save(&bytes).path()).unwrap();
    assert_eq!(report.package, "fixture");
    assert!(!report.complete);
    assert_eq!(report.payload.skipped_files, 1);
}
