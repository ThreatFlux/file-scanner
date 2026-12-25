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
    r"(?P<url>https?://(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,15}(?::[0-9]{1,5})?(?:/[A-Za-z0-9_./~-]{0,96})?)",
    r"|(?P<build>(?:vcs\.revision=[0-9a-f]{40,64}|go1\.\d{1,3}\.\d{1,3}|[Vv]ersion=\d+\.\d+\.\d+|github\.com/[\w.-]+/[\w.-]+(?:/v\d+)?/cmd/[\w.-]+))",
    r"|(?P<config>[A-Z][A-Z0-9]{1,23}(?:_[A-Z0-9]{1,24}){0,3}_(?:TOKEN|KEY|HOST|PROXY|CONFIG|ENDPOINT|DEBUG|URL|PASSWORD|SECRET))",
    r"|(?P<command>(?:^|\$ )(?:[a-z][\w.-]{1,19} [a-z][a-z-]{1,20} (?:[a-z-][\w-]*|--[\w-]+))(?: --[\w-]+)?)",
    r"|(?P<shell>(?i:(?:\b(?:powershell(?:\.exe)?|cmd\.exe|curl|wget|ssh|sudo)|/bin/(?:ba)?sh)\s+[-/][-\w./]{1,60}))",
)).expect("fixed highlight patterns")
});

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
        let stride = if encoding == StringEncoding::Ascii {
            1
        } else {
            2
        };
        let offset = |i| base + i * stride;
        if text.len() >= 7 && (text.contains(['/', '_', '.', '=', ' '])) {
            for captures in TOKENS.captures_iter(text).take(64) {
                let token = captures.get(0).expect("matched token");
                let value = token.as_str();
                let (kind, value) = if captures.name("url").is_some() {
                    ((0, "URL"), value.trim_end_matches(['.', '-']))
                } else if captures.name("build").is_some() {
                    ((1, "Build"), value)
                } else if captures.name("config").is_some() {
                    ((2, "Environment Variable"), value)
                } else {
                    if captures.name("command").is_some()
                        && !value.starts_with("$ ")
                        && !value.contains(" --")
                    {
                        continue;
                    }
                    ((3, "Command"), value)
                };
                let embedded =
                    token.start() > 0 && text.as_bytes()[token.start() - 1].is_ascii_alphanumeric();
                let quality = 3 * u8::from(captures.name("shell").is_some())
                    + u8::from(embedded)
                    + u8::from(text.len() > 512)
                    + 2 * u8::from(value.contains("LICENSE") || value.contains("/licenses/"));
                self.insert(kind, quality, offset(token.start()), encoding, value);
            }
        }
        let Some(category) = category else { return };
        let rank = match category {
            "IP Address" => 4,
            "Email" => 5,
            "File Path" => 6,
            "Version" | "Copyright" => 7,
            "Error/Warning" => 8,
            // Don't echo credential values into automatic summaries.
            "Password" | "API Key" | "Secret/Token" => {
                if text.len() <= MAX_VALUE {
                    self.insert((9, category), 0, base, encoding, "[redacted assignment]");
                }
                return;
            }
            _ => return,
        };
        if let Some((start, end)) = super::category_span(text) {
            let value = &text[start..end];
            // Concatenated string tables often turn versions into IPs and
            // SSH algorithm identifiers into email addresses.
            if matches!(category, "IP Address" | "Email") {
                let boundary = |c: char| c.is_ascii_whitespace() || "[]()<>:,;=\"'".contains(c);
                if text[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| !boundary(c))
                    || text[end..].chars().next().is_some_and(|c| !boundary(c))
                    || (category == "IP Address" && value.parse::<std::net::Ipv4Addr>().is_err())
                    || (category == "Email"
                        && (value.starts_with('%') || value.contains("@openssh.")))
                {
                    return;
                }
            }
            if matches!(category, "Error/Warning" | "Version" | "Copyright") && start != 0 {
                return;
            }
            let noisy = value.contains("/vendor/")
                || value.contains("/pkg/mod/")
                || value.contains("github.com/");
            self.insert(
                (rank, category),
                u8::from(noisy),
                offset(start),
                encoding,
                value,
            );
        }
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
