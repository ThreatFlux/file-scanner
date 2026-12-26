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
    r"(?P<url>(?i:https?)://(?:(?P<dns>(?:[A-Za-z0-9-]+\.)+",
    r"(?:(?i:xn--)[A-Za-z0-9-]{1,59}|[A-Za-z]{2,63}))\.?|(?i:localhost)\b\.?",
    r"|(?P<ipv4>(?:[0-9]{1,3}\.){3}[0-9]{1,3})\b|\[(?P<ipv6>[a-fA-F0-9:.]{2,45})\])",
    r"(?::(?P<port>[0-9]{1,5}))?(?P<path>/[A-Za-z0-9_./@~-]{0,96})?)",
    r"|(?P<build>(?:vcs\.revision=[0-9a-f]{40,64}|go1\.\d{1,3}\.\d{1,3}|[Vv]ersion=\d+\.\d+\.\d+|github\.com/[\w.-]+/[\w.-]+(?:/v\d+)?/cmd/[\w.-]+))",
    r"|(?P<config>[A-Z][A-Z0-9]{1,23}(?:_[A-Z0-9]{1,24}){0,3}_(?:TOKEN|KEY|HOST|PROXY|CONFIG|ENDPOINT|DEBUG|URL|PASSWORD|SECRET)(?:_[A-Z0-9]{1,24}){0,3})",
    r"|(?P<command>(?:^|\$ )(?:[a-z][\w.-]{1,19} [a-z][a-z-]{1,20} (?:[a-z-][\w-]*|--[\w-]+))(?: --[\w-]+)?)",
    r"|(?P<shell>(?i:(?:\b(?:powershell(?:\.exe)?|cmd\.exe|curl|wget|ssh|sudo)|/bin/(?:ba)?sh)\s+[-/][-\w./]{1,60}))",
)).expect("fixed highlight patterns")
});

// A prefix of a longer authority would send the reader to the wrong host.
fn url_kind(text: &str, captures: &regex::Captures<'_>, end: usize) -> Option<(u8, &'static str)> {
    if captures.name("path").is_none() {
        let tail = text[end..].trim_start_matches(['.', ',', ';']);
        let boundary = |c: char| c.is_ascii_whitespace() || "?#<>)]}\"'".contains(c);
        if !tail.chars().next().is_none_or(boundary) {
            return None;
        }
    }
    if let Some(port) = captures.name("port") {
        port.as_str().parse::<u16>().ok()?;
    }
    if let Some(host) = captures.name("dns") {
        // Validate DNS labels and Punycode, keeping the literal input for evidence.
        let name = host.as_str();
        if name.len() > 253
            || !idna::domain_to_ascii_strict(name)
                .ok()?
                .eq_ignore_ascii_case(name)
        {
            return None;
        }
    }
    if let Some(host) = captures.name("ipv4") {
        host.as_str().parse::<std::net::Ipv4Addr>().ok()?;
    }
    if let Some(host) = captures.name("ipv6") {
        host.as_str().parse::<std::net::Ipv6Addr>().ok()?;
    }
    Some((0, "URL"))
}

fn token_kind(text: &str, captures: &regex::Captures<'_>) -> Option<(u8, &'static str)> {
    if let Some(url) = captures.name("url") {
        return url_kind(text, captures, url.end());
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

// Clip a long path only after the entire host and port fit in the
// excerpt. Leave oversized authorities for the length check in insert.
fn url_excerpt(url: &str) -> &str {
    let excerpt = url
        .get(..MAX_VALUE)
        .filter(|prefix| {
            prefix
                .split_once("://")
                .is_some_and(|(_, rest)| rest.contains('/'))
        })
        .unwrap_or(url);
    excerpt.trim_end_matches(['.', '-'])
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
        // A decoded wide string and literal ASCII have different uses in rules.
        if let Some(pos) = group
            .iter()
            .position(|(_, row)| row.value == value && row.encoding == encoding)
        {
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
        if super::has_url_userinfo(text) {
            return;
        }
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
        self.observe_tokens(base, stride, encoding, text);
        if let Some(category) = category {
            self.observe_category(base, stride, encoding, text, category);
        }
    }

    fn observe_tokens(&mut self, base: usize, stride: usize, encoding: StringEncoding, text: &str) {
        if text.len() >= 7 && text.contains(['/', '_', '.', '=', ' ']) {
            for captures in TOKENS.captures_iter(text).take(64) {
                let token = captures.get(0).expect("matched token");
                let Some(kind) = token_kind(text, &captures) else {
                    continue;
                };
                let value = if kind.1 == "URL" {
                    url_excerpt(token.as_str())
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
                    if seen.insert((&row.value, row.encoding.name())) {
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
            "https://XN--BCHER-KVA.example:9443/docs",
            "http://host.example.XN--P1AI:443",
        ] {
            let mut ranked = Highlights::default();
            ranked.observe(0, StringEncoding::Ascii, url, None);
            assert_eq!(ranked.finish()[0].value, url);
        }
    }

    #[test]
    fn ranked_urls_keep_valid_bracketed_ipv6_endpoints_and_offsets() {
        let data = b"see https://[2001:db8::1]/payload\0http://[::1]:8080/ready\0\
                     HTTP://[::FFFF:192.0.2.1]:443\0https://[abcd:::1]/bad\0http://[127.0.0.1]\0";
        let scan = scan_bytes_limited(
            data,
            4,
            &ScanLimits {
                keep_plain: 0,
                keep_categorized: 0,
                only: None,
            },
        )
        .unwrap();
        let urls: Vec<_> = scan
            .highlights
            .iter()
            .filter(|row| row.category.as_deref() == Some("URL"))
            .collect();
        assert_eq!(urls.len(), 3);
        assert_eq!(urls[0].offset, 4);
        assert_eq!(urls[0].value, "https://[2001:db8::1]/payload");
        assert_eq!(urls[1].value, "http://[::1]:8080/ready");
        assert_eq!(urls[2].value, "HTTP://[::FFFF:192.0.2.1]:443");
        for row in urls {
            assert_eq!(
                &data[row.offset..row.offset + row.value.len()],
                row.value.as_bytes()
            );
        }
    }

    #[test]
    fn ranked_evidence_preserves_root_dots_at_the_authority_boundary() {
        for url in [
            "http://example.org./path",
            "http://example.org.:8080/path",
            "https://example.xn--p1ai.:443/item",
            "http://example.org.attacker/path",
        ] {
            let mut ranked = Highlights::default();
            ranked.observe(3, StringEncoding::Ascii, url, Some("URL"));
            let rows = ranked.finish();
            assert_eq!(rows.len(), 1, "{url}");
            assert_eq!(rows[0].value, url);
        }
    }

    #[test]
    fn ranked_evidence_deduplicates_within_each_encoding() {
        let url = "https://example.org/a";
        let mut ranked = Highlights::default();
        ranked.observe(4, StringEncoding::Utf16Le, url, Some("URL"));
        ranked.observe(60, StringEncoding::Ascii, &format!("x{url}"), Some("URL"));
        ranked.observe(96, StringEncoding::Ascii, &format!("x{url}"), Some("URL"));
        let rows = ranked.finish();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (rows[0].encoding, rows[0].offset),
            (StringEncoding::Utf16Le, 4)
        );
        assert_eq!(
            (rows[1].encoding, rows[1].offset),
            (StringEncoding::Ascii, 61)
        );
        assert!(rows.iter().all(|r| r.value == url));
    }

    #[test]
    fn ranked_urls_keep_idna_hosts_and_skip_userinfo() {
        let mut ranked = Highlights::default();
        ranked.observe(
            0,
            StringEncoding::Ascii,
            "https://user.name@example.org/path",
            Some("URL"),
        );
        let url = "https://host.example.xn--p1ai/path";
        ranked.observe(42, StringEncoding::Ascii, url, Some("URL"));
        let rows = ranked.finish();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].value, url);
        assert_eq!(rows[0].offset, 42);
    }

    #[test]
    fn ranked_url_requires_a_complete_authority() {
        let mut ranked = Highlights::default();
        for value in [
            "https://prefix.example-continued/path",
            "https://host.example.xn--a/path",
            "https://-broken.example/path",
            "https://example-.org/",
            "https://host.example.xn--p1ai:65536/",
            "http://host.example:123456/path",
            "http://host.example:65536/path",
            "https://[::1]trailing",
            "http://user.name@elsewhere.test/",
        ] {
            ranked.observe(0, StringEncoding::Ascii, value, Some("URL"));
        }
        assert!(ranked.finish().is_empty());
        let mut ranked = Highlights::default();
        ranked.observe(
            0,
            StringEncoding::Ascii,
            "https://example.org/a@b",
            Some("URL"),
        );
        assert_eq!(ranked.finish()[0].value, "https://example.org/a@b");
    }

    #[test]
    fn long_paths_preserve_the_whole_ipv6_authority() {
        let url = format!(
            "https://[2001:db8:1234:5678:90ab:cdef:192.0.2.1]:8080/{}",
            "x".repeat(100)
        );
        let mut ranked = Highlights::default();
        ranked.observe(0, StringEncoding::Ascii, &url, Some("URL"));
        assert_eq!(ranked.finish()[0].value, &url[..MAX_VALUE]);

        let oversized = format!("https://{}example.org/", "longlabel.".repeat(15));
        let mut ranked = Highlights::default();
        ranked.observe(0, StringEncoding::Ascii, &oversized, Some("URL"));
        assert!(ranked.finish().is_empty());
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
