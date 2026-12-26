//! Decode a path without evaluating arbitrary Rust expressions or macros.
use super::{block_end, line_end, MAX_BUILD_PATH};
use std::str::Chars;

// Bound comments, escapes and empty concat! parts even when they emit no bytes.
const MAX_SOURCE_BYTES: usize = 12 * MAX_BUILD_PATH;
const MAX_CONCAT_DEPTH: usize = 16;

/// Read just the first argument. A dynamic suffix invalidates the entire path.
pub(super) fn argument(text: &str) -> Option<String> {
    let end = text.floor_char_boundary(MAX_SOURCE_BYTES);
    let mut input = text[..end].chars();
    let mut path = String::new();
    skip(&mut input)?;
    value(&mut input, &mut path, 0)?;
    skip(&mut input)?;
    let complete = match input.next() {
        Some(')' | ']' | '}' | ',') => true,
        None => end == text.len(),
        _ => false,
    };
    (complete && !path.is_empty()).then_some(path)
}

/// The string or `concat!` at the start of `text`, whatever follows it.
pub(super) fn leading(text: &str) -> Option<String> {
    let end = text.floor_char_boundary(MAX_SOURCE_BYTES);
    let mut path = String::new();
    value(&mut text[..end].chars(), &mut path, 0)?;
    Some(path)
}

fn skip(input: &mut Chars<'_>) -> Option<()> {
    loop {
        let rest = input.as_str().trim_start();
        let end = if rest.starts_with("//") {
            line_end(rest.as_bytes(), 0)
        } else if rest.starts_with("/*") {
            block_end(rest.as_bytes(), 0)?
        } else {
            *input = rest.chars();
            return Some(());
        };
        *input = rest[end..].chars();
    }
}

fn value(input: &mut Chars<'_>, path: &mut String, depth: usize) -> Option<()> {
    let rest = input.as_str();
    if let Some(tail) = rest
        .strip_prefix("concat")
        .or_else(|| rest.strip_prefix("r#concat"))
    {
        if depth >= MAX_CONCAT_DEPTH {
            return None;
        }
        *input = tail.chars();
        return concat(input, path, depth + 1);
    }
    let raw = match input.next()? {
        '"' => None,
        'r' => {
            let (hashes, tail) = input.as_str().split_once('"')?;
            if hashes.len() > 255 || !hashes.bytes().all(|b| b == b'#') {
                return None;
            }
            *input = tail.chars();
            Some(hashes)
        }
        _ => return None,
    };
    string(input, path, raw)
}

fn concat_delimiter(input: &mut Chars<'_>) -> Option<char> {
    skip(input)?;
    if input.next()? != '!' {
        return None;
    }
    skip(input)?;
    match input.next()? {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        _ => None,
    }
}

fn concat(input: &mut Chars<'_>, path: &mut String, depth: usize) -> Option<()> {
    let close = concat_delimiter(input)?;
    loop {
        skip(input)?;
        if input.as_str().starts_with(close) {
            input.next()?;
            return Some(());
        }
        value(input, path, depth)?;
        skip(input)?;
        match input.next()? {
            ',' => {}
            c if c == close => return Some(()),
            _ => return None,
        }
    }
}

fn normalized(input: &mut Chars<'_>) -> Option<char> {
    match input.next()? {
        '\r' => (input.next()? == '\n').then_some('\n'),
        ch => Some(ch),
    }
}

fn string(input: &mut Chars<'_>, path: &mut String, raw: Option<&str>) -> Option<()> {
    let suffix = raw.unwrap_or_default();
    loop {
        match normalized(input)? {
            '"' => {
                if let Some(rest) = input.as_str().strip_prefix(suffix) {
                    *input = rest.chars();
                    return Some(());
                }
                path.push('"');
            }
            '\\' if raw.is_none() => escape(input, path)?,
            ch => path.push(ch),
        }
        if path.len() > MAX_BUILD_PATH {
            return None;
        }
    }
}

fn escape(input: &mut Chars<'_>, path: &mut String) -> Option<()> {
    path.push(match normalized(input)? {
        ch @ ('\\' | '"' | '\'') => ch,
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        '0' => '\0',
        'x' => ascii(input)?,
        'u' => unicode(input)?,
        '\n' => {
            *input = input
                .as_str()
                .trim_start_matches([' ', '\t', '\n', '\r'])
                .chars();
            return Some(());
        }
        _ => return None,
    });
    Some(())
}

fn ascii(input: &mut Chars<'_>) -> Option<char> {
    let byte = input.next()?.to_digit(16)? * 16 + input.next()?.to_digit(16)?;
    char::from_u32(byte).filter(char::is_ascii)
}

fn unicode(input: &mut Chars<'_>) -> Option<char> {
    if input.next()? != '{' {
        return None;
    }
    let mut code = 0;
    let mut digits = 0;
    loop {
        match input.next()? {
            '}' if digits > 0 => return char::from_u32(code),
            '_' if digits > 0 => {}
            ch if digits < 6 => {
                code = code * 16 + ch.to_digit(16)?;
                digits += 1;
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_first_path() {
        let source = " /* a /* b */ */ // file\n \"h\\x65\\u{6_c}l\\\r\n  o.rs\" ] mod next;";
        assert_eq!(argument(source).as_deref(), Some("hello.rs"));
        assert_eq!(
            argument(r#""a\"b\\c\'d", next"#).as_deref(),
            Some("a\"b\\c'd")
        );
        assert_eq!(
            argument(r###"r##"a"#\b"##); next"###).as_deref(),
            Some("a\"#\\b")
        );
    }

    #[test]
    fn joins_nested_literal_parts() {
        let source = r##"concat /* a */ ! ("hel", concat![r#"per"#, concat!{".", "rs"}], ))"##;
        assert_eq!(argument(source).as_deref(), Some("helper.rs"));
    }

    #[test]
    fn rejects_malformed_or_dynamic_paths() {
        for source in [
            r#""unfinished"#,
            r#"r#"unfinished""#,
            r#""bad\q""#,
            r#""\x80""#,
            r#""\u{_61}""#,
            r#""\u{D800}""#,
            r#""\u{0000000}""#,
            r#""a" /* open"#,
            r#""a" + suffix"#,
            r#"concat!("x" "y")"#,
            r#"concat!("x"]"#,
            r#"concat!(env!("OUT_DIR"), "/a.rs")"#,
            r#"concat!("a", dynamic)"#,
        ] {
            assert_eq!(argument(source), None, "{source}");
        }
    }

    #[test]
    fn bounds_source_work_depth_and_total_decoded_bytes() {
        let limit = "é".repeat(MAX_BUILD_PATH / 2);
        assert_eq!(argument(&format!(r#""{limit}""#)), Some(limit.clone()));
        assert_eq!(argument(&format!(r#"concat!("{limit}", "x")"#)), None);
        let nested = MAX_CONCAT_DEPTH + 1;
        let deep = format!("{}\"x\"{}", "concat!(".repeat(nested), ")".repeat(nested));
        assert_eq!(argument(&deep), None);
        let long = format!("\"x\"{}+ suffix", " ".repeat(MAX_SOURCE_BYTES));
        assert_eq!(argument(&long), None);
    }
}
