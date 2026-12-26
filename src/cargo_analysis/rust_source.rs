//! Text rules for Rust source, and the files compiled into a build script.
use super::LoadedPackage;
use crate::archive_analysis::capped_text;
use crate::package_scan::{self, SourceFinding};
use regex::Regex;
use std::{collections::HashSet, ops::Range, sync::LazyLock};

struct Rule {
    category: &'static str,
    pattern: Regex,
    label: &'static str,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
        ("process-exec", r"\bCommand\s*::\s*new\s*\(", "Starts an external process"),
        ("network", r"\b(?:reqwest|ureq|TcpStream|UdpSocket)\s*::", "Network client or socket"),
        ("credential-access", r"\b(?:CARGO_REGISTRY_TOKEN|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|SSH_AUTH_SOCK)\b|\.cargo/credentials", "References a credential source"),
        ("code-loading", r"\b(?:Library\s*::\s*new|dlopen|LoadLibrary[AW]?)\s*\(", "Loads a dynamic library"),
        ("linker", r"cargo::?rustc-(?:link-arg|link-search|flags)", "Changes compiler or linker inputs"),
    ].into_iter().map(|(category, pattern, label)| Rule {
        category, pattern: Regex::new(pattern).expect("static Rust pattern"), label,
    }).collect()
});

/// Lists one location per rule and file: the first in code, or else the first
/// in a comment, marked so that it does not raise the risk.
pub(super) fn findings(
    path: &str,
    bytes: &[u8],
    compile_time: bool,
    findings: &mut Vec<SourceFinding>,
) {
    let text = String::from_utf8_lossy(bytes);
    let comments = comments(&text);
    for rule in RULES.iter() {
        let mut commented = None;
        let code = rule.pattern.find_iter(&text).find(|hit| {
            let in_comment = is_inside(&comments, hit.start());
            if in_comment && commented.is_none() {
                commented = Some(*hit);
            }
            !in_comment
        });
        let Some(hit) = code.or(commented) else {
            continue;
        };
        let severity = match (rule.category, compile_time) {
            ("credential-access" | "network", true) => "High",
            ("credential-access", _) | (_, true) => "Medium",
            _ => "Low",
        };
        findings.push(SourceFinding {
            rule: rule.label.into(),
            category: rule.category.into(),
            severity: severity.into(),
            file: capped_text(path, package_scan::MAX_REPORTED_PATH),
            line: text[..hit.start()].bytes().filter(|&b| b == b'\n').count() + 1,
            evidence: hit.as_str().chars().take(160).collect(),
            in_comment: code.is_none(),
        });
    }
}

fn is_inside(ranges: &[Range<usize>], at: usize) -> bool {
    let after = ranges.partition_point(|range| range.start <= at);
    after > 0 && ranges[after - 1].contains(&at)
}

/// The comments of a Rust file, in order. Comment signs inside string and
/// character literals do not start one.
fn comments(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    visit_spans(text, |range, comment| {
        if comment {
            found.push(range);
        }
    });
    found
}

/// Both findings and module discovery need the same literal boundaries.
fn visit_spans(text: &str, mut visit: impl FnMut(Range<usize>, bool)) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let end = match (byte, bytes.get(at + 1)) {
            (b'/', Some(b'/')) => line_end(bytes, at),
            (b'/', Some(b'*')) => block_end(bytes, at),
            (b'"', _) => quoted_end(bytes, at),
            (b'\'', _) => char_end(text, at),
            (b'r', Some(b'"' | b'#')) => raw_string_end(bytes, at),
            _ => at + 1,
        };
        if end > at + 1 {
            visit(at..end, byte == b'/');
        }
        at = end;
    }
}

fn line_end(bytes: &[u8], at: usize) -> usize {
    bytes[at..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(bytes.len(), |n| at + n)
}

/// Block comments nest.
fn block_end(bytes: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut at = start;
    while at + 1 < bytes.len() {
        match &bytes[at..at + 2] {
            b"/*" => {
                depth += 1;
                at += 2;
            }
            b"*/" => {
                depth -= 1;
                at += 2;
                if depth == 0 {
                    return at;
                }
            }
            _ => at += 1,
        }
    }
    bytes.len()
}

fn quoted_end(bytes: &[u8], start: usize) -> usize {
    let mut at = start + 1;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\\' => at += 2,
            b'"' => return at + 1,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// The end of a character literal, or the next byte for a lifetime.
fn char_end(text: &str, start: usize) -> usize {
    let mut chars = text[start + 1..].char_indices();
    match chars.next() {
        // At least one character is escaped, which may be a quote.
        Some((_, '\\')) => text[start + 1..]
            .char_indices()
            .skip(2)
            .take(12)
            .find(|(_, c)| *c == '\'')
            .map_or(start + 1, |(n, _)| start + n + 2),
        Some(_) => match chars.next() {
            Some((n, '\'')) => start + n + 2,
            _ => start + 1,
        },
        None => start + 1,
    }
}

/// The end of `r"..."` or `r#"..."#`, or the next byte when `r` starts or
/// ends a name.
fn raw_string_end(bytes: &[u8], start: usize) -> usize {
    let name = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80;
    // `br` and `cr` are prefixes too, when no name ends in them.
    let mut before = start;
    if before > 0 && matches!(bytes[before - 1], b'b' | b'c') {
        before -= 1;
    }
    if before > 0 && name(bytes[before - 1]) {
        return start + 1;
    }
    let hashes = bytes[start + 1..]
        .iter()
        .take_while(|&&b| b == b'#')
        .count();
    let open = start + 1 + hashes;
    // Rust accepts at most 255 signs.
    if hashes > 255 || bytes.get(open) != Some(&b'"') {
        return start + 1;
    }
    let mut at = open + 1;
    while let Some(quote) = bytes[at..].iter().position(|&b| b == b'"') {
        at += quote + 1;
        if bytes[at..]
            .iter()
            .take(hashes)
            .filter(|&&b| b == b'#')
            .count()
            == hashes
        {
            return at + hashes;
        }
    }
    bytes.len()
}

/// Hide examples in comments and literals before matching declarations.
/// Keep byte offsets and mark string bounds to recover path arguments later.
fn module_code(text: &str) -> String {
    let mut code = text.as_bytes().to_vec();
    visit_spans(text, |range, comment| {
        code[range.clone()].fill(b' ');
        if !comment && matches!(text.as_bytes()[range.start], b'"' | b'r') {
            code[range.start] = b'"';
            code[range.end - 1] = b'"';
        }
    });
    String::from_utf8(code).expect("entire UTF-8 comments and literals were masked")
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum BuildName<'a> {
    Module(&'a str),
    File(&'a str),
}

impl<'a> BuildName<'a> {
    fn read(text: &'a str, named: &regex::Captures<'_>) -> Option<Self> {
        if let Some(module) = named.get(1) {
            return Some(Self::Module(&text[module.range()]));
        }
        let literal = &text[named.get(2)?.range()];
        let (_, rest) = literal.split_once('"')?;
        let (file, _) = rest.rsplit_once('"')?;
        (!file.is_empty()).then_some(Self::File(file))
    }

    fn name_len(self) -> usize {
        match self {
            Self::Module(name) | Self::File(name) => name.len(),
        }
    }
}

/// Where a module or file named in `path` may be.
fn places(path: &str, named: BuildName<'_>) -> Vec<String> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    let mut places = Vec::new();
    for parent in [dir.to_owned(), format!("{dir}/{stem}")] {
        match named {
            BuildName::Module(module) => {
                places.push(format!("{parent}/{module}.rs"));
                places.push(format!("{parent}/{module}/mod.rs"));
            }
            BuildName::File(file) => places.push(super::target_path(&format!("{parent}/{file}"))),
        }
    }
    places
}

/// Most module and file names followed from a build script, and the longest
/// path they are looked up below.
const MAX_BUILD_NAMES: usize = 2000;
const MAX_BUILD_PATH: usize = 4096;

/// Files compiled into the build script: the script and, transitively, the
/// modules and files it names. Conditional code remains possible. Past the
/// limits every Rust file counts as part of the script.
pub(super) fn build_files(loaded: &LoadedPackage, script: Option<&str>) -> HashSet<String> {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\bmod\s+(?:r#)?(\w+)\s*;|",
            r"(?:#\s*\[\s*(?:(?:r#)?cfg_attr\s*\([^\[\]]*,\s*)?(?:r#)?path\s*=\s*|",
            r#"\binclude\s*!\s*[(\[{]\s*)(" *")"#,
        ))
        .expect("static Rust pattern")
    });
    let mut files = HashSet::new();
    let mut names = 0usize;
    let mut next: Vec<String> = script.map(str::to_owned).into_iter().collect();
    while let Some(path) = next.pop() {
        let Some(content) = loaded.file(&path).and_then(|file| file.content.as_deref()) else {
            continue;
        };
        if !files.insert(path.clone()) {
            continue;
        }
        let text =
            String::from_utf8_lossy(&content[..content.len().min(package_scan::MAX_FILE_BYTES)]);
        let code = module_code(&text);
        let mut seen = HashSet::new();
        for named in NAMED
            .captures_iter(&code)
            .filter_map(|m| BuildName::read(&text, &m))
        {
            if !seen.insert(named) {
                continue;
            }
            names += 1;
            if names > MAX_BUILD_NAMES || path.len() + named.name_len() > MAX_BUILD_PATH {
                files.extend(
                    loaded
                        .files
                        .iter()
                        .filter(|file| file.path.ends_with(".rs"))
                        .map(|file| file.path.clone()),
                );
                return files;
            }
            next.extend(places(&path, named));
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_build_declarations_elevate_runtime_modules() -> anyhow::Result<()> {
        let script = r##"
            /* outer /* mod nested; */ #[path = "outside.rs"] mod fake; */
            fn main() {} // include!("trailing.rs");
            const DOC: &str = "https://site/ mod example;";
            const RAW: &str = r#"#[path = "literal.rs"] mod nothing;"#;
            mod /* local helper */ helper;
            #[path = r#"other.rs"#] mod renamed;
            include! /* source */ ("extra.in");
        "##;
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("demo");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("build.rs"), script)?;
        for file in [
            "nested.rs",
            "outside.rs",
            "trailing.rs",
            "example.rs",
            "literal.rs",
            "helper.rs",
            "other.rs",
            "extra.in",
        ] {
            std::fs::write(root.join(file), "fn run(){ reqwest::get(url); }")?;
        }
        let loaded = package_scan::load(
            dir.path(),
            package_scan::ContainerKind::Directory,
            &package_scan::Selector {
                is_manifest: |_| false,
                is_source: |_| true,
            },
        )?;
        let files = build_files(&loaded, Some("demo/build.rs"));
        let expected = [
            "demo/build.rs",
            "demo/helper.rs",
            "demo/other.rs",
            "demo/extra.in",
        ];
        assert_eq!(files, HashSet::from(expected.map(str::to_owned)));
        Ok(())
    }

    #[test]
    fn comments_end_where_the_compiler_ends_them() {
        for (text, expected) in [
            ("a // b\nc", vec!["// b"]),
            ("a /* b /* c */ d */ e", vec!["/* b /* c */ d */"]),
            (r#""// no" // yes"#, vec!["// yes"]),
            (r#""\"/*" /* yes */"#, vec!["/* yes */"]),
            (r###"r#"" /* "# // yes"###, vec!["// yes"]),
            (r#"br"\" // yes"#, vec!["// yes"]),
            (r#"'"' /* yes */ '"'"#, vec!["/* yes */"]),
            (r"'\'' // yes", vec!["// yes"]),
            (r"b'\\' // yes", vec!["// yes"]),
            (r"'\u{2f}' // yes", vec!["// yes"]),
            ("fn a<'a>(b: &'a u8) {} // yes", vec!["// yes"]),
            ("let r#type = var\"/*\"; // yes", vec!["// yes"]),
            ("1 / 2 /", vec![]),
            ("/* open", vec!["/* open"]),
            ("/*/ x */", vec!["/*/ x */"]),
            ("\"open // no", vec![]),
        ] {
            let found: Vec<_> = comments(text).into_iter().map(|r| &text[r]).collect();
            assert_eq!(found, expected, "{text}");
        }
    }
}
