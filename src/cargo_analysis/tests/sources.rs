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
