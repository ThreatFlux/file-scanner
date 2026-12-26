//! Find modules that a macro can load. Macros are not expanded, so what a
//! call holds is not tied to one module: every file it names is followed.
use super::{literals, LoadedPackage, Source};
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock};

/// The files of a package by the end of their path. A macro can use a path in
/// another directory than the one that names it.
pub(super) struct Files {
    /// Reversed paths that end in a slash, sorted.
    reversed: Vec<(Vec<u8>, String)>,
    asked: HashSet<Vec<u8>>,
}

impl Files {
    pub(super) fn new(loaded: &LoadedPackage) -> Self {
        let files = loaded.files.iter().filter(|file| file.content.is_some());
        let mut reversed: Vec<_> = files
            .map(|file| (reverse(&file.path), file.path.clone()))
            .collect();
        reversed.sort_unstable();
        let asked = HashSet::new();
        Self { reversed, asked }
    }

    /// Add the files whose path ends in `name`. `None` when there are too many.
    fn find(&mut self, name: &str, next: &mut Vec<Source>, remaining: &mut usize) -> Option<()> {
        let mut parts = Vec::new();
        let name = name.replace('\\', "/");
        for part in name.split('/') {
            match part {
                "" | "." => {}
                ".." => drop(parts.pop()),
                _ => parts.push(part),
            }
        }
        let key = reverse(&parts.join("/"));
        if parts.is_empty() || self.asked.contains(&key) {
            return Some(());
        }
        let first = self.reversed.partition_point(|(path, _)| *path < key);
        for (path, file) in &self.reversed[first..] {
            if !path.starts_with(&key) {
                break;
            }
            *remaining = remaining.checked_sub(1)?;
            next.push(Source::at(file.clone()));
        }
        self.asked.insert(key);
        Some(())
    }

    /// Follow the files named in the macros of `text`, whose comments and
    /// literals are masked in `code`. False when a macro can load others.
    pub(super) fn follow(
        &mut self,
        text: &str,
        code: &str,
        next: &mut Vec<Source>,
        remaining: &mut usize,
    ) -> bool {
        static CALL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\w\s*!\s*(?:(?:r#)?\w+\s*)?[(\[{]").expect("static Rust pattern")
        });
        static NAME: LazyLock<Regex> =
            LazyLock::new(|| Regex::new("\" *\"|\\bconcat\\s*!").expect("static Rust pattern"));
        static RENAMED: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\binclude\s+as\b").expect("static Rust pattern"));
        let mut known = !RENAMED.is_match(code);
        let mut at = 0;
        while let Some(call) = CALL.find_at(code, at) {
            at = end(code, call.end() - 1);
            let name = |c: char| c.is_alphanumeric() || c == '_';
            let start = code[..call.start()].trim_end_matches(name).len();
            known &= !makes_modules(&code[start..at]);
            for name in NAME.find_iter(&code[call.start()..at]) {
                let Some(name) = literals::leading(&text[call.start() + name.start()..]) else {
                    continue;
                };
                if self.find(&name, next, remaining).is_none() {
                    return false;
                }
            }
        }
        known
    }
}

fn reverse(path: &str) -> Vec<u8> {
    path.bytes().rev().chain(*b"/").collect()
}

/// The end of the bracket group that opens at `start`, or of the text.
fn end(code: &str, start: usize) -> usize {
    let mut depth = 0usize;
    for (at, byte) in code.bytes().enumerate().skip(start) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth <= 1 => return at + 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
    }
    code.len()
}

/// Whether a macro can make a module or an include that its text does not
/// show. A definition can place what it holds in any module, and an attribute
/// it builds can be a path.
fn makes_modules(call: &str) -> bool {
    static BUILT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:mod|include)\b|#\s*!?\s*(?:\$|\[\s*(?:\$|(?:r#)?(?:path|cfg_attr)\b))")
            .expect("static Rust pattern")
    });
    static PART: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\bToken\s*!\s*\[\s*mod\s*\]|",
            r"\bmod\b(?P<module>\s+(?:r#)?\w+\s*[;{]|\s*#)?|",
            r"\binclude\b(?P<include>\s*[!=:.(])?",
        ))
        .expect("static Rust pattern")
    });
    (call.contains("macro_rules") && BUILT.is_match(call))
        || PART.captures_iter(call).any(|part| {
            !part[0].starts_with("Token") && part.name("module").or(part.name("include")).is_none()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loose_parts_make_modules() {
        for (call, expected) in [
            ("a!(mod b;)", false),
            ("a!(mod b { c })", false),
            ("quote!(mod #b {})", false),
            ("Token![mod]", false),
            ("a!(include = 1, include!(b), model, included)", false),
            ("a!(mod)", true),
            ("a!(mod b)", true),
            ("a!(mod $b;)", true),
            ("a!(include b)", true),
            ("macro_rules! a { () => { mod b; } }", true),
            ("macro_rules! a { () => { fn b() {} } }", false),
            (
                "macro_rules! a { ($a:tt) => { #[doc = $a] fn b() {} } }",
                false,
            ),
            ("macro_rules! a { ($a:meta) => { #[$a] b!(); } }", true),
            ("macro_rules! a { ($a:tt) => { # $a b!(); } }", true),
            ("macro_rules! a { () => { include!(b); } }", true),
            ("b!(macro_rules! a { () => { mod b; } })", true),
        ] {
            assert_eq!(makes_modules(call), expected, "{call}");
        }
    }

    #[test]
    fn a_call_ends_at_its_own_bracket() {
        for (code, expected) in [("(a[b]{c})d", 9), ("(a", 2), ("()", 2), (")", 1)] {
            assert_eq!(end(code, 0), expected);
        }
    }
}
