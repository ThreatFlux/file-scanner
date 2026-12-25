//! Select short evidence spans while scanning, before the file-order list is cut.
//! Each category gets a turn before the next URL or path can consume the budget.

use super::{FoundString, StringEncoding};
use regex::Regex;
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

const PER_CATEGORY: usize = 12;
const MAX_VALUE: usize = 144;

// A printable run can contain a whole string table. Find individual indicators,
// in particular in Go binaries, where the strings are stored back to back.
static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
    r"(?P<url>(?i:https?)://(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?i:localhost)\b|(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)(?::[0-9]{1,5})?(?:/[A-Za-z0-9_./~-]{0,96})?)",
    r"|(?P<build>(?:vcs\.revision=[0-9a-f]{40,64}|go1\.\d{1,3}\.\d{1,3}|[Vv]ersion=\d+\.\d+\.\d+|github\.com/[\w.-]+/[\w.-]+(?:/v\d+)?/cmd/[\w.-]+))",
    r"|(?P<config>[A-Z][A-Z0-9]{1,23}(?:_[A-Z0-9]{1,24}){0,3}_(?:TOKEN|KEY|HOST|PROXY|CONFIG|ENDPOINT|DEBUG|URL|PASSWORD|SECRET))",
    r"|(?P<command>(?:^|\$ )(?:[a-z][\w.-]{1,19} [a-z][a-z-]{1,20} (?:[a-z-][\w-]*|--[\w-]+))(?: --[\w-]+)?)",
    r"|(?P<shell>(?i:(?:\b(?:powershell(?:\.exe)?|cmd\.exe|curl|wget|ssh|sudo)|/bin/(?:ba)?sh)\s+[-/][-\w./]{1,60}))",
)).expect("fixed highlight patterns")
});

fn token_kind(captures: &regex::Captures<'_>) -> Option<(u8, &'static str)> {
    if let Some(url) = captures.name("url") {
        let host = url.as_str().split_once("://")?.1.split([':', '/']).next()?;
        if host.bytes().all(|c| c == b'.' || c.is_ascii_digit()) {
            host.parse::<std::net::Ipv4Addr>().ok()?;
        }
        return Some((0, "URL"));
    }
    if captures.name("build").is_some() {
        return Some((1, "Build"));
    }
    if captures.name("config").is_some() {
        return Some((2, "Environment Variable"));
    }
    if let Some(command) = captures.name("command") {
        if !command.as_str().starts_with("$ ") && !command.as_str().contains(" --") {
            return None;
        }
    }
    Some((3, "Command"))
}

// Concatenated string tables can turn versions into IPs and SSH algorithm
// identifiers into email addresses.
fn address_span(text: &str, category: &str, start: usize, end: usize) -> bool {
    let boundary = |c: char| c.is_ascii_whitespace() || "[]()<>:,;=\"'".contains(c);
    if !text[..start].chars().next_back().is_none_or(boundary)
        || !text[end..].chars().next().is_none_or(boundary)
    {
        return false;
    }
    let value = &text[start..end];
    match category {
        "IP Address" => value.parse::<std::net::Ipv4Addr>().is_ok(),
        "Email" => !value.starts_with('%') && !value.contains("@openssh."),
        _ => false,
    }
}

/// First by quality, then by offset. Candidates are bounded even on inputs
/// with millions of unique strings.
#[derive(Default)]
pub(super) struct Highlights {
    groups: BTreeMap<(u8, &'static str), Vec<(u8, FoundString)>>,
}

impl Highlights {
    fn insert(
        &mut self,
        kind: (u8, &'static str),
        quality: u8,
        offset: usize,
        encoding: StringEncoding,
        value: &str,
    ) {
        if value.is_empty() || value.len() > MAX_VALUE {
            return;
        }
        let group = self.groups.entry(kind).or_default();
        if group.len() == PER_CATEGORY
            && group
                .last()
                .is_some_and(|(q, row)| (*q, row.offset) <= (quality, offset))
        {
            return;
        }
        if let Some(pos) = group.iter().position(|(_, row)| row.value == value) {
            if (group[pos].0, group[pos].1.offset) <= (quality, offset) {
                return;
            }
            group.remove(pos);
        }
        let at = group.partition_point(|(q, row)| (*q, row.offset) <= (quality, offset));
        group.insert(
            at,
            (
                quality,
                FoundString {
                    offset,
                    encoding,
                    value: value.into(),
                    category: Some(kind.1.into()),
                },
            ),
        );
        group.truncate(PER_CATEGORY);
    }

    pub(super) fn observe(
        &mut self,
        base: usize,
        encoding: StringEncoding,
        text: &str,
        category: Option<&'static str>,
    ) {
        // A URL or a command may itself be the secret. Check the complete
        // printable run before extracting spans, regardless of primary label.
        if let Some(label) = super::credential_assignment(text) {
            if text.len() <= MAX_VALUE {
                self.insert((9, label), 0, base, encoding, "[redacted assignment]");
            }
            return;
        }
        let stride = if encoding == StringEncoding::Ascii {
            1
        } else {
            2
        };
        if text.len() >= 7 && text.contains(['/', '_', '.', '=', ' ']) {
            for captures in TOKENS.captures_iter(text).take(64) {
                let token = captures.get(0).expect("matched token");
                let Some(kind) = token_kind(&captures) else {
                    continue;
                };
                let value = if kind.1 == "URL" {
                    token.as_str().trim_end_matches(['.', '-'])
                } else {
                    token.as_str()
                };
                let embedded =
                    token.start() > 0 && text.as_bytes()[token.start() - 1].is_ascii_alphanumeric();
                let quality = 3 * u8::from(captures.name("shell").is_some())
                    + u8::from(embedded)
                    + u8::from(text.len() > 512)
                    + 2 * u8::from(value.contains("LICENSE") || value.contains("/licenses/"));
                self.insert(
                    kind,
                    quality,
                    base + token.start() * stride,
                    encoding,
                    value,
                );
            }
        }
        if let Some(category) = category {
            self.observe_category(base, stride, encoding, text, category);
        }
    }

    fn observe_category(
        &mut self,
        base: usize,
        stride: usize,
        encoding: StringEncoding,
        text: &str,
        category: &'static str,
    ) {
        let rank = match category {
            "IP Address" => 4,
            "Email" => 5,
            "File Path" => 6,
            "Version" | "Copyright" => 7,
            "Error/Warning" => 8,
            _ => return,
        };
        let Some((start, end)) = super::category_span(text) else {
            return;
        };
        if matches!(category, "IP Address" | "Email") && !address_span(text, category, start, end) {
            return;
        }
        if rank >= 7 && start != 0 {
            return;
        }
        let value = &text[start..end];
        let noisy = ["/vendor/", "/pkg/mod/", "github.com/"]
            .iter()
            .any(|s| value.contains(s));
        self.insert(
            (rank, category),
            u8::from(noisy),
            base + start * stride,
            encoding,
            value,
        );
    }

    pub(super) fn finish(self) -> Vec<FoundString> {
        let mut seen = HashSet::new();
        let mut result = Vec::new();
        // Give build, configuration and command examples a second turn
        // before boilerplate copyright notices and generic error strings.
        for round in 0..=PER_CATEGORY {
            for ((rank, _), rows) in &self.groups {
                let Some(index) = round.checked_sub(usize::from(*rank >= 7)) else {
                    continue;
                };
                if let Some((_, row)) = rows.get(index) {
                    if seen.insert(&row.value) {
                        result.push(row.clone());
                    }
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::{scan_bytes_limited, ScanLimits};

    #[test]
    fn keeps_late_evidence_and_suppresses_noise_and_duplicates() {
        let data = b"https://H9\0https://cli.example.org/help\0https://cli.example.org/help\0$ tool repo list\0go1.26.1\0TOKEN=sample\0MY_TOKEN\0";
        let scan = scan_bytes_limited(
            data,
            4,
            &ScanLimits {
                keep_plain: 1,
                keep_categorized: 1,
                only: None,
            },
        )
        .unwrap();
        let top = scan.highlights;
        assert_eq!(top[0].value, "https://cli.example.org/help");
        assert_eq!(
            top.iter()
                .filter(|v| v.category.as_deref() == Some("URL"))
                .count(),
            1
        );
        for wanted in ["go1.26.1", "$ tool repo list", "MY_TOKEN"] {
            let row = top.iter().find(|v| v.value == wanted).unwrap();
            assert_eq!(
                &data[row.offset..row.offset + wanted.len()],
                wanted.as_bytes()
            );
        }
        assert!(!top.iter().any(|row| row.value.contains("sample")));
    }

    #[test]
    fn review_ranks_complete_hostnames_with_numeric_or_local_prefixes() {
        for url in [
            "http://localhost.evil.example/path",
            "http://127.0.0.1.example.org/app",
            "https://localhost:9443/test",
            "http://127.0.0.1/ready",
        ] {
            let mut ranked = Highlights::default();
            ranked.observe(0, StringEncoding::Ascii, url, None);
            assert_eq!(ranked.finish()[0].value, url);
        }
    }

    #[test]
    fn selected_utf16_span_has_a_byte_offset() {
        let mut ranked = Highlights::default();
        ranked.observe(
            10,
            StringEncoding::Utf16Be,
            "go https://example.org",
            Some("URL"),
        );
        assert_eq!(ranked.finish()[0].offset, 16);
    }
}
