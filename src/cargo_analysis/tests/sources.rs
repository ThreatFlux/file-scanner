//! Which files a build compiles.
use super::*;

#[test]
fn a_file_used_as_two_modules_is_followed_as_both() -> Result<()> {
    for build in [
        "#[path = \"helper.rs\"] mod a; mod helper;",
        "mod helper; #[path = \"helper.rs\"] mod a;",
    ] {
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", build),
            ("helper.rs", "mod inner;"),
            ("inner.rs", NETWORK),
            ("helper/inner.rs", NETWORK),
        ])?;
        assert_network(&report, "inner.rs", "High");
        assert_network(&report, "helper/inner.rs", "High");
    }
    Ok(())
}

#[test]
fn resolves_static_macro_paths_without_promoting_examples() -> Result<()> {
    let manifest = format!("{MAIN}[lib]\nproc-macro=true\n");
    for source in [
        "include!(concat!(\"hel\", \"per.rs\"));",
        "include!(\"hel\\x70er.rs\");",
        "#[path = \"hel\\u{70}er.rs\"] mod entry;",
        "include!(r#\"helper.rs\"#);",
        r#"#[path = "helper.rs"] #[doc = concat!{"helper"}] mod renamed;"#,
    ] {
        let report = analyze(&[
            ("Cargo.toml", &manifest),
            ("src/lib.rs", source),
            ("src/helper.rs", NETWORK),
            ("examples/unused.rs", NETWORK),
        ])?;
        assert!(report.complete, "{source}: {:?}", report.notes);
        assert_network(&report, "src/helper.rs", "High");
        assert_network(&report, "examples/unused.rs", "Low");
    }
    Ok(())
}

#[test]
fn unresolved_include_discloses_incomplete_coverage() -> Result<()> {
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", "include!(env!(\"GENERATED\"));"),
        ("generated.rs", NETWORK),
    ])?;
    assert!(!report.complete);
    assert!(report
        .notes
        .iter()
        .any(|note| note.contains("module resolution")));
    assert_network(&report, "generated.rs", "High");
    Ok(())
}

#[test]
fn unresolved_paths_keep_static_inputs_from_both_roots() -> Result<()> {
    let manifest = format!("{MAIN}build='setup'\n[lib]\nproc-macro=true\n");
    let source = r#"
        include!("before.in");
        include!{env!("GENERATED")}
        include!("after.in");
    "#;
    let report = analyze(&[
        ("Cargo.toml", &manifest),
        ("src/lib.rs", source),
        ("src/before.in", NETWORK),
        ("src/after.in", NETWORK),
        ("setup", NETWORK),
    ])?;
    assert!(!report.complete);
    for path in ["src/before.in", "src/after.in", "setup"] {
        assert_network(&report, path, "High");
    }
    Ok(())
}

#[test]
fn inline_override_is_relative_to_the_containing_source() -> Result<()> {
    let manifest = format!("{MAIN}[lib]\nproc-macro=true\n");
    let helper =
        "#[path = \"nested\"] mod inline { #[path = \"../child.rs\"] mod child; } mod sibling;";
    let report = analyze(&[
        ("Cargo.toml", &manifest),
        ("src/lib.rs", "mod helper;"),
        ("src/helper.rs", helper),
        ("src/nested/other.rs", ""),
        ("src/child.rs", NETWORK),
        ("src/helper/child.rs", NETWORK),
        ("src/helper/sibling.rs", NETWORK),
    ])?;
    assert_network(&report, "src/child.rs", "High");
    assert_network(&report, "src/helper/child.rs", "Low");
    assert_network(&report, "src/helper/sibling.rs", "High");
    Ok(())
}

#[test]
fn path_attributes_do_not_leak_past_unrelated_items() -> Result<()> {
    for item in [
        "fn unrelated() {}",
        "struct Unrelated;",
        "const UNRELATED: bool = false;",
        "use std::fs;",
    ] {
        let build = format!(r#"#[path = "decoy.rs"] {item} mod actual; fn main() {{}}"#);
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", &build),
            ("actual.rs", NETWORK),
            ("decoy.rs", NETWORK),
        ])?;
        assert!(report.complete, "{item}: {:?}", report.notes);
        assert_network(&report, "actual.rs", "High");
        assert_network(&report, "decoy.rs", "Low");
    }
    Ok(())
}

#[test]
fn conditional_inline_path_follows_both_directories_until_the_module_ends() -> Result<()> {
    let build = r#"
        #[cfg_attr(all(), path = "other")]
        mod inline {
            pub mod helper;
            #[path = "extra"] mod child;
        }
        mod sibling;
    "#;
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", build),
        ("other/helper.rs", NETWORK),
        ("inline/helper.rs", NETWORK),
        ("other/extra", NETWORK),
        ("inline/extra", NETWORK),
        ("sibling.rs", NETWORK),
        ("other/sibling.rs", NETWORK),
        ("inline/sibling.rs", NETWORK),
    ])?;
    assert!(report.complete, "{:?}", report.notes);
    for path in [
        "other/helper.rs",
        "inline/helper.rs",
        "other/extra",
        "inline/extra",
        "sibling.rs",
    ] {
        assert_network(&report, path, "High");
    }
    assert_network(&report, "other/sibling.rs", "Low");
    assert_network(&report, "inline/sibling.rs", "Low");
    Ok(())
}
