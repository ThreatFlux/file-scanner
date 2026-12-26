//! Find the module paths in an attribute whose comments and literals are masked.
use regex::Regex;
use std::sync::LazyLock;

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
/// Every one in a `cfg_attr` counts, whatever its condition.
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
    let values = PATH.find_iter(attribute).take(limit);
    (values.map(|found| found.end()).collect(), conditional)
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
}
