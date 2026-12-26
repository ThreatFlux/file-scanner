//! Find the module paths in an attribute whose comments and literals are masked.
use regex::Regex;
use std::{ops::Range, sync::LazyLock};

pub(super) struct Paths {
    /// Where the value of each `path = value` starts.
    pub(super) values: Vec<usize>,
    pub(super) conditional: bool,
    /// Written as `#![...]`.
    pub(super) inner: bool,
    /// Bytes of the attribute from its bracket on.
    pub(super) length: usize,
}

/// Read the attribute whose bracket opens `code`. `None` when it has no end.
pub(super) fn read(code: &str, inner: bool) -> Option<Paths> {
    let length = end(code)?;
    let (values, conditional) = paths(&code[..length]);
    Some(Paths {
        values,
        conditional,
        inner,
        length,
    })
}

/// The length of the bracket group at the start of `code`.
fn end(code: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (at, byte) in code.bytes().enumerate() {
        match byte {
            b'[' => depth += 1,
            b']' if depth == 1 => return Some(at + 1),
            b']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    None
}

/// `path = value` stands alone or, once or several times, in a `cfg_attr`.
/// Every one in a `cfg_attr` counts, whatever its condition, except those in
/// the condition itself.
fn paths(attribute: &str) -> (Vec<usize>, bool) {
    static KIND: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\[\s*(?:r#)?(?:path\s*=|(cfg_attr)\b)").expect("static Rust pattern")
    });
    static PATH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bpath\s*=").expect("static Rust pattern"));
    let Some(kind) = KIND.captures(attribute) else {
        return (Vec::new(), false);
    };
    let conditional = kind.get(1).is_some();
    let limit = if conditional { usize::MAX } else { 1 };
    let conditions = conditions(attribute).unwrap_or_default();
    let values = PATH
        .find_iter(attribute)
        .take(limit)
        .filter(|found| {
            let after = conditions.partition_point(|range| range.start <= found.start());
            after == 0 || !conditions[after - 1].contains(&found.start())
        })
        .map(|found| found.end())
        .collect();
    (values, conditional)
}

/// The condition of each `cfg_attr`, in order. `None` when one of them is not
/// plain: skipping the wrong text would hide a module, so none is skipped.
fn conditions(attribute: &str) -> Option<Vec<Range<usize>>> {
    static OPEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bcfg_attr\s*\(").expect("static Rust pattern"));
    if !balanced(attribute) {
        return None;
    }
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(open) = OPEN.find_at(attribute, at) {
        at = open.end() + condition_length(&attribute[open.end()..])?;
        found.push(open.end()..at);
    }
    Some(found)
}

/// Whether every bracket is closed by its own kind.
fn balanced(code: &str) -> bool {
    let mut open = Vec::new();
    code.bytes().all(|byte| match byte {
        b'(' | b'[' | b'{' => {
            open.push(byte);
            true
        }
        b')' => open.pop() == Some(b'('),
        b']' => open.pop() == Some(b'['),
        b'}' => open.pop() == Some(b'{'),
        _ => true,
    }) && open.is_empty()
}

/// The length of the first argument at the start of `code`: a name, a name
/// with a string, or a name with a list of these in parentheses. `None` for
/// anything else, such as brackets, braces and macro fragments.
fn condition_length(code: &str) -> Option<usize> {
    static ITEM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^\s*(?:(?:r#)?\w+(?:\s*::\s*(?:r#)?\w+)*\s*",
            r#"(?:(?P<open>\()|=\s*" *"\s*)?|(?P<text>" *"\s*))"#,
        ))
        .expect("static Rust pattern")
    });
    let mut depth = 0usize;
    let mut at = 0;
    loop {
        // A list can be empty or end in a comma.
        let rest = code[at..].trim_start();
        if depth == 0 || !rest.starts_with(')') {
            let item = ITEM.captures(&code[at..])?;
            if depth == 0 && item.name("text").is_some() {
                return None;
            }
            at += item.get(0)?.end();
            if item.name("open").is_some() {
                depth += 1;
                continue;
            }
        } else {
            at = code.len() - rest.len();
        }
        while depth > 0 && code[at..].starts_with(')') {
            depth -= 1;
            at += 1;
            at = code.len() - code[at..].trim_start().len();
        }
        match (code.as_bytes().get(at)?, depth) {
            (b',' | b')', 0) => return Some(at),
            (b',', _) => at += 1,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_end_at_their_own_bracket() {
        assert_eq!(end("[a [b] c] d]"), Some(9));
        for code in ["[a", "a]", "", "[[]"] {
            assert_eq!(end(code), None, "{code}");
        }
    }

    #[test]
    fn only_module_paths_are_read() {
        for (attribute, values, conditional) in [
            ("[path = \"a\"]", vec![7], false),
            ("[ r#path=\"a\"]", vec![9], false),
            (
                "[cfg_attr(a, path=1, cfg_attr(b, path=2))]",
                vec![18, 38],
                true,
            ),
            ("[cfg_attr(a, b![path], path=1)]", vec![28], true),
            ("[cfg_attr(a, target_path=1)]", vec![], true),
            ("[serde(path=1)]", vec![], false),
        ] {
            assert_eq!(paths(attribute), (values, conditional), "{attribute}");
        }
    }

    /// The text of the values found after the masking that callers do.
    fn followed(attribute: &str) -> Vec<&str> {
        let (values, _) = paths(&super::super::module_code(attribute));
        let value = |at: usize| attribute[at..].split('"').nth(1).unwrap();
        values.into_iter().map(value).collect()
    }

    const PLAIN: &[&str] = &[
        r#"path = "no""#,
        r#"all(a, path = "no", any(path = "no"))"#,
        r#"any(a, not(b), path = "no",)"#,
        r#" /* , */ all( /* ) */ ) "#,
        r#"feature = "a, ) path = \"no\"""#,
        r##"feature = r#"a", path = "no"#"##,
        r#"version("1.2")"#,
        "a::b",
        "r#true",
    ];

    /// Not a name, a name with a string or a list of these.
    const UNCLEAR: &[&str] = &[
        "",
        "a b",
        "a(",
        "a((b)",
        "a)",
        "any(a, b",
        r#"feature = "a" b"#,
        r#"feature = b"a""#,
        r#""a""#,
        "a[b, c]",
        "any(a, b]",
        "a{b, c}",
        "a!(b, c)",
        "$a",
        "$($a),*",
        "'a'",
        "a = 1",
        "a == \"b\"",
    ];

    #[test]
    fn a_plain_condition_holds_no_module_path() {
        for condition in PLAIN {
            let attribute = format!(r#"[cfg_attr({condition}, path = "yes")]"#);
            assert_eq!(followed(&attribute), ["yes"], "{attribute}");
            let nested = format!(
                r#"[cfg_attr({condition}, path = "one", cfg_attr({condition}, path = "two"), path = "three")]"#
            );
            assert_eq!(followed(&nested), ["one", "two", "three"], "{nested}");
        }
    }

    #[test]
    fn a_condition_alone_names_no_module() {
        assert!(followed(r#"[cfg_attr(path = "no", doc = "a")]"#).is_empty());
        assert!(followed(r#"[cfg_attr(path = "no")]"#).is_empty());
    }

    #[test]
    fn an_unclear_condition_hides_nothing() {
        for condition in UNCLEAR {
            for attribute in [
                format!(r#"[cfg_attr({condition}, path = "yes")]"#),
                format!(r#"[cfg_attr(a, cfg_attr({condition}, path = "yes"))]"#),
                format!(r#"[cfg_attr(a {condition} path = "yes")]"#),
            ] {
                assert!(followed(&attribute).contains(&"yes"), "{attribute}");
            }
        }
        // One unclear condition keeps the values of the clear ones as well.
        let mixed = r#"[cfg_attr(path = "a", cfg_attr($b, path = "c"))]"#;
        assert_eq!(followed(mixed), ["a", "c"]);
    }
}
