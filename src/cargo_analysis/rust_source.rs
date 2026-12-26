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
    let bytes = text.as_bytes();
    let mut found = Vec::new();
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
        if byte == b'/' && end > at + 1 {
            found.push(at..end);
        }
        at = end;
    }
    found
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

/// Where a module or file named in `path` may be.
fn places(path: &str, named: &regex::Captures<'_>) -> Vec<String> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    let mut places = Vec::new();
    for parent in [dir.to_owned(), format!("{dir}/{stem}")] {
        if let Some(module) = named.get(1) {
            let module = module.as_str();
            places.push(format!("{parent}/{module}.rs"));
            places.push(format!("{parent}/{module}/mod.rs"));
        } else if let Some(file) = named.get(2).or_else(|| named.get(3)) {
            places.push(super::target_path(&format!("{parent}/{}", file.as_str())));
        }
    }
    places
}

/// Most module and file names followed from a build script, and the longest
/// path they are looked up below.
const MAX_BUILD_NAMES: usize = 2000;
const MAX_BUILD_PATH: usize = 4096;

/// Files compiled into the build script: the script and, transitively, the
/// modules and files it names. Every place a module may be in is accepted, and
/// names in comments and disabled code count too. Past the limits every Rust
/// file counts as part of the script.
pub(super) fn build_files(loaded: &LoadedPackage, script: Option<&str>) -> HashSet<String> {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"\bmod\s+(?:r#)?(\w+)\s*;|\bpath\s*=\s*"([^"]+)"|\binclude\s*!\s*[(\[{]\s*"([^"]+)""#,
        )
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
        let mut seen = HashSet::new();
        for named in NAMED.captures_iter(&text) {
            let whole = named.get(0).map_or("", |m| m.as_str());
            if !seen.insert(whole.to_owned()) {
                continue;
            }
            names += 1;
            if names > MAX_BUILD_NAMES || path.len() + whole.len() > MAX_BUILD_PATH {
                files.extend(
                    loaded
                        .files
                        .iter()
                        .filter(|file| file.path.ends_with(".rs"))
                        .map(|file| file.path.clone()),
                );
                return files;
            }
            next.extend(places(&path, &named));
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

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
