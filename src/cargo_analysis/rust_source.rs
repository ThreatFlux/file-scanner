//! Text rules for Rust source, and the files compiled into a build script.
mod attributes;
mod literals;
mod macros;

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
/// in a comment, marked and one severity step lower.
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
        let in_comment = code.is_none();
        let severity = match (rule.category, compile_time) {
            ("credential-access" | "network", true) if in_comment => "Medium",
            ("credential-access" | "network", true) => "High",
            // The step below Medium for a comment.
            _ if in_comment => "Low",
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
            in_comment,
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
            (b'/', Some(b'*')) => block_end(bytes, at).unwrap_or(bytes.len()),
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
fn block_end(bytes: &[u8], start: usize) -> Option<usize> {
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
                    return Some(at);
                }
            }
            _ => at += 1,
        }
    }
    None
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

const MAX_BUILD_NAMES: usize = 2000;
const MAX_BUILD_PATH: usize = 4096;

// The lexer hides braces and keywords inside comments and literals.
static DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bmod\s+(?:r#)?(?P<module>\w+)\s*(?P<ending>[;{])|",
        r"\bmod\s+(?P<generated>\$)|",
        r"\binclude\s*!\s*(?P<open>[(\[{])|",
        r"#\s*!?\s*(?P<attribute>\[)|[{};$]",
    ))
    .expect("static Rust pattern")
});

/// The entry point and mod.rs look for modules in their own directory.
/// A foo.rs module instead looks for its children in foo/.
#[derive(Clone, Eq, Hash, PartialEq)]
struct Source {
    path: String,
    children: String,
}

impl Source {
    fn at(path: String) -> Self {
        let children = parent(&path).to_owned();
        Self { path, children }
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

#[derive(Default)]
struct Scope {
    // Each cfg_attr can add an alternative until the module scope ends.
    directories: Vec<String>,
    paths: Vec<String>,
    unconditional: bool,
    depth: usize,
    modules: Vec<(usize, Vec<String>)>,
}

impl Scope {
    fn boundary(&mut self, token: &str) {
        self.unconditional = false;
        if token == "$" {
            // A macro puts an item or a visibility here. A path before it may
            // be used up, so the default location is followed as well.
            return;
        }
        // A non-module item consumes its own path attributes.
        self.paths.clear();
        if token == "{" {
            self.depth += 1;
        } else if token == "}" {
            if self
                .modules
                .last()
                .is_some_and(|(level, _)| *level == self.depth)
            {
                if let Some((_, parent)) = self.modules.pop() {
                    self.directories = parent;
                }
            }
            self.depth = self.depth.saturating_sub(1);
        }
    }

    fn declare(&mut self, name: &str, inline: bool, next: &mut Vec<Source>) {
        let mut paths = std::mem::take(&mut self.paths);
        let defaults = !std::mem::take(&mut self.unconditional);
        let children = self.directories.iter().map(|dir| format!("{dir}/{name}"));
        if inline {
            if defaults {
                paths.extend(children);
            }
            self.depth += 1;
            let parent = std::mem::replace(&mut self.directories, paths);
            self.modules.push((self.depth, parent));
        } else {
            next.extend(paths.into_iter().map(Source::at));
            if defaults {
                for child in children {
                    Self::external(child, next);
                }
            }
        }
    }

    /// include! is relative to its file. Count the opening brace that the
    /// declaration match consumed so its closing brace cannot exit a module.
    fn include(
        &mut self,
        source: &str,
        open: &str,
        argument: &str,
        next: &mut Vec<Source>,
    ) -> Option<()> {
        self.boundary(open);
        let file = literals::argument(argument)?;
        next.push(Source::at(resolved_path(parent(source), &file)?));
        Some(())
    }

    fn rename(&mut self, source: &str, argument: &str, remaining: &mut usize) -> Option<()> {
        // Charge each possible directory to bound nested conditional paths.
        *remaining = remaining.checked_sub(self.directories.len())?;
        let file = literals::argument(argument)?;
        if self.modules.is_empty() {
            self.paths.push(resolved_path(parent(source), &file)?);
        } else {
            for dir in &self.directories {
                self.paths.push(resolved_path(dir, &file)?);
            }
        }
        Some(())
    }

    /// Read every path of the attribute at the start of `text`. False when
    /// that leaves a module location open.
    fn attribute(
        &mut self,
        source: &str,
        text: &str,
        paths: &attributes::Paths,
        remaining: &mut usize,
    ) -> bool {
        if paths.values.is_empty() {
            return true;
        }
        let mut resolved = true;
        for &value in &paths.values {
            // One unresolved path must not hide the others.
            resolved &= self.rename(source, &text[value..], remaining).is_some();
        }
        self.unconditional |= !paths.conditional && resolved;
        // An inner path moves the module around it, which was entered already.
        resolved && !paths.inner
    }

    /// The directories of the scope, charged to the budget, with room for a
    /// name of `length` bytes.
    fn charge(&self, length: usize, remaining: &mut usize) -> Option<()> {
        *remaining = remaining.checked_sub(self.directories.len())?;
        self.directories
            .iter()
            .all(|dir| dir.len() + length <= MAX_BUILD_PATH)
            .then_some(())
    }

    fn external(children: String, next: &mut Vec<Source>) {
        next.push(Source {
            path: format!("{children}.rs"),
            children: children.clone(),
        });
        next.push(Source {
            path: format!("{children}/mod.rs"),
            children,
        });
    }
}

fn resolved_path(base: &str, file: &str) -> Option<String> {
    let path = super::target_path(&format!("{base}/{file}"));
    (path.len() <= MAX_BUILD_PATH).then_some(path)
}

fn references(
    source: Source,
    text: &str,
    files: &mut macros::Files,
    next: &mut Vec<Source>,
    remaining: &mut usize,
) -> Option<bool> {
    let code = module_code(text);
    let mut complete = files.follow(text, &code, next, remaining);
    let mut scope = Scope {
        directories: vec![source.children],
        ..Scope::default()
    };
    let mut end = 0;
    for token in DECLARATION.captures_iter(&code) {
        let span = token.get(0)?;
        if span.start() < end {
            continue; // Part of an attribute, such as a macro in a doc string.
        }
        if span.len() == 1 {
            scope.boundary(span.as_str());
            continue;
        }
        if let Some(open) = token.name("attribute") {
            let Some(paths) = attributes::read(&code[open.start()..], span.as_str().contains('!'))
            else {
                complete = false;
                break;
            };
            end = open.start() + paths.length;
            complete &= scope.attribute(&source.path, &text[open.start()..], &paths, remaining);
            continue;
        }
        scope.charge(span.len(), remaining)?;
        if let Some(name) = token.name("module") {
            let inline = token.name("ending")?.as_str() == "{";
            scope.declare(name.as_str(), inline, next);
        } else if let Some(open) = token.name("open") {
            let argument = &text[span.end()..];
            // An unresolved expression must not hide later literal includes.
            complete &= scope
                .include(&source.path, open.as_str(), argument, next)
                .is_some();
        } else {
            complete = false; // A macro makes up the module name.
        }
    }
    Some(complete)
}

/// A dynamic include or a traversal limit leaves the exact source set
/// unknown. Check every Rust file as a potential compile-time input.
pub(super) fn build_files<'a>(
    loaded: &LoadedPackage,
    roots: impl IntoIterator<Item = &'a str>,
) -> (HashSet<String>, bool) {
    let mut files = HashSet::new();
    let mut named = macros::Files::new(loaded);
    // One file can be compiled as two modules with different directories.
    let mut seen = HashSet::new();
    let mut remaining = MAX_BUILD_NAMES;
    let mut complete = true;
    let mut next: Vec<_> = roots
        .into_iter()
        .map(|s| Source::at(s.to_owned()))
        .collect();
    while let Some(source) = next.pop() {
        let Some(content) = loaded
            .file(&source.path)
            .and_then(|file| file.content.as_deref())
        else {
            continue;
        };
        if !seen.insert(source.clone()) {
            continue;
        }
        files.insert(source.path.clone());
        // Keep queued roots and known files, even when extensionless.
        if remaining == 0 {
            complete = false;
            continue;
        }
        let text =
            String::from_utf8_lossy(&content[..content.len().min(package_scan::MAX_FILE_BYTES)]);
        if references(source, &text, &mut named, &mut next, &mut remaining) != Some(true) {
            complete = false;
        }
    }
    if !complete {
        files.extend(
            loaded
                .files
                .iter()
                .filter(|file| file.path.ends_with(".rs"))
                .map(|file| file.path.clone()),
        );
    }
    (files, complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILD_SCRIPT: &str = r##"
        /* outer /* mod nested; */ #[path = "outside.rs"] mod fake; */
        fn main() {} // include!("trailing.rs");
        const DOC: &str = "https://site/ mod example;";
        const RAW: &str = r#"#[path = "literal.rs"] mod nothing;"#;
        mod /* local helper */ helper;
        #[path = r#"other.rs"#] mod renamed;
        mod inline { include! /* source */ {"extra.in"} mod nested; }
    "##;
    const RUNTIME: &str = "fn run(){ reqwest::get(url); }";

    #[test]
    fn only_build_declarations_elevate_runtime_modules() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("demo");
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("build.rs"), BUILD_SCRIPT)?;
        for name in [
            "nested", "outside", "trailing", "example", "literal", "helper", "other",
        ] {
            std::fs::write(root.join(format!("{name}.rs")), RUNTIME)?;
        }
        std::fs::write(root.join("extra.in"), RUNTIME)?;
        std::fs::create_dir(root.join("inline"))?;
        std::fs::write(root.join("inline/nested.rs"), RUNTIME)?;
        let loaded = package_scan::load(
            dir.path(),
            package_scan::ContainerKind::Directory,
            &package_scan::Selector {
                is_manifest: |_| false,
                is_source: |_| true,
            },
        )?;
        let (files, complete) = build_files(&loaded, ["demo/build.rs"]);
        assert!(complete);
        let expected = [
            "demo/build.rs",
            "demo/helper.rs",
            "demo/other.rs",
            "demo/extra.in",
            "demo/inline/nested.rs",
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
