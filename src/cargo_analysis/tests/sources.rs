//! Which files a build compiles, and what their source shows.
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
        "pub fn unrelated() { if true {} }",
        "struct Unrelated { a: u8 }",
        "enum Unrelated { A }",
        "unrelated!();",
        "unrelated!{}",
        "mod unrelated {}",
        "#[allow(unused)] static A: u8 = 1;",
    ] {
        for attribute in [
            r#"#[path = "decoy.rs"]"#,
            r#"#[cfg_attr(all(), path = "decoy.rs")]"#,
        ] {
            let build = format!("{attribute} {item} mod actual; fn main() {{}}");
            let report = analyze(&[
                ("Cargo.toml", MAIN),
                ("build.rs", &build),
                ("actual.rs", NETWORK),
                ("decoy.rs", NETWORK),
            ])?;
            assert!(report.complete, "{build}: {:?}", report.notes);
            assert_network(&report, "actual.rs", "High");
            assert_network(&report, "decoy.rs", "Low");
        }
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

#[test]
fn a_path_reaches_its_module_across_attributes_and_visibility() -> Result<()> {
    for (between, default) in [
        ("", "Low"),
        ("pub(crate)", "Low"),
        ("#[doc = concat!{\"a\"}] #[allow(unused)] pub", "Low"),
        // What a macro puts here is unknown, so both files are followed.
        ("$visibility", "High"),
    ] {
        let build = format!("#[path = \"other.rs\"] {between} mod actual;");
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", &build),
            ("other.rs", NETWORK),
            ("actual.rs", NETWORK),
        ])?;
        assert_network(&report, "other.rs", "High");
        assert_network(&report, "actual.rs", default);
    }
    Ok(())
}

#[test]
fn every_conditional_path_is_followed() -> Result<()> {
    let build = "#[cfg_attr(a, doc = concat![\"d\"], path = \"one.rs\")]
        #[cfg_attr(b, path = \"two.rs\", cfg_attr(c, path = \"three.rs\"))]
        mod four;";
    let files = ["one.rs", "two.rs", "three.rs", "four.rs"];
    let mut package = vec![("Cargo.toml", MAIN), ("build.rs", build)];
    package.extend(files.map(|file| (file, NETWORK)));
    let report = analyze(&package)?;
    assert!(report.complete, "{:?}", report.notes);
    for file in files {
        assert_network(&report, file, "High");
    }
    Ok(())
}

#[test]
fn unresolvable_module_declarations_make_the_report_incomplete() -> Result<()> {
    for build in [
        "macro_rules! a { ($n:ident) => { mod $n; } } a!(hidden);",
        "mod a { #![path = \"b\"] mod hidden; }",
        "#[path = $file] mod a;",
        "#[cfg_attr(a, path = \"b.rs\") mod a;",
    ] {
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", build),
            ("hidden.rs", NETWORK),
        ])?;
        assert!(!report.complete, "{build}");
        assert_network(&report, "hidden.rs", "High");
    }
    Ok(())
}

#[test]
fn a_condition_cannot_hide_the_path_after_it() -> Result<()> {
    for (condition, decoy) in [
        (r#"path = "decoy.rs""#, "Low"),
        (r#"any(a, path = "decoy.rs")"#, "Low"),
        (r##"feature = r#"(", "#, path = "decoy.rs""##, "High"),
        (r#"all(a, b = "(\"") /* ( */"#, "Low"),
        // Not a plain condition: everything is followed.
        (r#"a!(path = "decoy.rs")"#, "High"),
    ] {
        let build = format!("#[cfg_attr({condition}, path = \"other.rs\")] mod actual;");
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", &build),
            ("other.rs", NETWORK),
            ("actual.rs", NETWORK),
            ("decoy.rs", NETWORK),
        ])?;
        assert_network(&report, "other.rs", "High");
        assert_network(&report, "actual.rs", "High");
        assert_network(&report, "decoy.rs", decoy);
    }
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
    assert!(report
        .source_findings
        .iter()
        .all(|f| f.severity == "Medium"));
    assert_eq!(report.risk_level, "low");
    // One step below Medium, and nothing is below Low.
    let source = "// GITHUB_TOKEN\n// Command::new(a)\n";
    let report = analyze(&[("Cargo.toml", MAIN), ("src/lib.rs", source)])?;
    assert_eq!(report.source_findings.len(), 2);
    assert!(report.source_findings.iter().all(|f| f.severity == "Low"));
    // The text in a string is not a comment, and code behind one counts.
    let build = "fn main() { let a = \"/*\"; reqwest::get(url); } // reqwest::get(url)\n";
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("Cargo.lock", lock),
        ("build.rs", build),
    ])?;
    assert!(!report.source_findings[0].in_comment);
    assert_eq!(report.source_findings[0].severity, "High");
    assert_eq!(report.risk_level, "high");
    Ok(())
}

#[test]
fn a_macro_cannot_hide_the_file_it_loads() -> Result<()> {
    for (rule, call) in [
        // Paths that the macro turns into an attribute of the module.
        (
            "#[cfg_attr($a:meta, $b:meta)] $i:item) => { #[$a] $i",
            r#"#[cfg_attr(path = "code.rs", path = "other.rs")] mod actual;"#,
        ),
        (
            "#[cfg_attr($l:literal $a:meta, $b:meta)] $i:item) => { #[$a] $i",
            r#"#[cfg_attr('x' path = "code.rs", path = "other.rs")] mod actual;"#,
        ),
        (
            "$a:meta, $i:item) => { #[$a] $i",
            r#"path = "code.rs", mod actual;"#,
        ),
        (
            "$a:tt $i:item) => { # $a $i",
            r##"[path = r#"./code.rs"#] mod actual;"##,
        ),
        (
            "$a:meta, $i:item) => { #[$a] $i",
            r#"path = concat!("co", "de.rs"), mod actual;"#,
        ),
        ("$i:item) => { #[path = \"code.rs\"] $i", "mod actual;"),
        (
            "$k:ident $v:literal) => { #[$k = $v] mod actual;",
            r#"path "code.rs""#,
        ),
        // Declarations made from parts, or placed in another module.
        ("$k:ident) => { $k code;", "mod"),
        ("$k:ident $n:ident) => { $k $n;", "mod code"),
        ("$i:item) => { mod deep { $i }", "mod code;"),
        ("$k:ident $v:literal) => { $k!($v);", r#"include "code.rs""#),
    ] {
        let build = format!("macro_rules! m {{ ({rule} }}; }}\nm! {{ {call} }}\nfn main() {{}}");
        let file = if rule.contains("deep") {
            "deep/code.rs"
        } else {
            "code.rs"
        };
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", &build),
            ("actual.rs", ""),
            (file, NETWORK),
        ])?;
        assert_network(&report, file, "High");
        assert_eq!(report.risk_level, "high", "{build}");
    }
    Ok(())
}

#[test]
fn ordinary_macros_leave_the_report_complete() -> Result<()> {
    let build = r#"
        macro_rules! data { ($a:tt $v:vis $n:ident) => { #[doc = $a] $v struct $n; } }
        data! { "other.txt" pub Data }
        cfg_if! { if #[cfg(unix)] { mod unix; } }
        fn main() { println!("cargo:rerun-if-changed=runtime.rs"); “é!(“”) }
    "#;
    let report = analyze(&[
        ("Cargo.toml", MAIN),
        ("build.rs", build),
        ("unix.rs", NETWORK),
        ("runtime.rs", NETWORK),
    ])?;
    assert!(report.complete, "{:?}", report.notes);
    assert_network(&report, "unix.rs", "High");
    assert_network(&report, "runtime.rs", "Low");
    Ok(())
}

#[test]
fn macros_from_other_places_do_not_hide_a_file() -> Result<()> {
    let define = "macro_rules! m { ($i:item) => { #[path = \"code.rs\"] $i } }";
    let nested = "macro_rules! m { ($a:tt $n:ident) => {
        macro_rules! inner { () => { # $a mod $n; } } inner! {} } }
        m! { [path = \"code.rs\"] actual }";
    let renamed = "use std::include as load; load! { concat!(\"code\", \".rs\") }";
    let fragment = "macro_rules! m { ($p:expr) => { include! { $p } } }
        m! { concat!(stringify!(code), \".rs\") }";
    let outer = "#[macro_use] mod shared; mod user;";
    for (build, shared, file) in [
        (nested, "", "code.rs"),
        (renamed, "", "code.rs"),
        (fragment, "", "code.rs"),
        // Defined in one module and used in another directory.
        (outer, define, "user/code.rs"),
    ] {
        let build = format!("{build}\nfn main() {{}}");
        let report = analyze(&[
            ("Cargo.toml", MAIN),
            ("build.rs", &build),
            ("shared.rs", shared),
            ("user/mod.rs", "m! { mod actual; }"),
            ("actual.rs", ""),
            (file, NETWORK),
        ])?;
        assert_network(&report, file, "High");
        assert_eq!(report.risk_level, "high", "{build}");
    }
    // The compiler reads this text for a procedural macro.
    let manifest = format!("{MAIN}[lib]\nproc-macro=true\n");
    let source = "#[proc_macro] pub fn m(_: TokenStream) -> TokenStream {
        include_str!(\"code.txt.rs\").parse().unwrap() }";
    let report = analyze(&[
        ("Cargo.toml", &manifest),
        ("src/lib.rs", source),
        ("src/code.txt.rs", NETWORK),
    ])?;
    assert_network(&report, "src/code.txt.rs", "High");
    Ok(())
}
