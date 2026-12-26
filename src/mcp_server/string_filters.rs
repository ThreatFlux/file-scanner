//! The same filter spelling and category semantics on both string tools.

use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum Pattern {
    Enabled(bool),
    Expression(String),
}

/// The search tool has always supported the intersection of a substring and
/// a separate regex. The list tool accepts one matcher at a time.
pub fn filters<'a>(
    query: Option<&'a str>,
    filter: Option<&'a str>,
    pattern: Option<&'a Pattern>,
) -> Result<(Option<&'a str>, Option<&'a str>), String> {
    if query.is_some() && filter.is_some() && query != filter {
        return Err("query and filter are aliases. Pass just one text value.".into());
    }
    let literal = query.or(filter).filter(|s| !s.is_empty());
    match pattern {
        Some(Pattern::Enabled(true)) if literal.is_none() =>
            Err("regex: true needs a nonempty filter or query. You can also pass the pattern directly as regex.".into()),
        Some(Pattern::Enabled(true)) => Ok((None, literal)),
        Some(Pattern::Expression(expr)) => Ok((literal, Some(expr))),
        _ => Ok((literal, None)),
    }
}

/// Match concrete labels and tracker families, e.g. both URL and network.
/// Compile the existing tracker definitions once instead of running a tracker
/// (and retaining every row) during filtered rescans of large files.
pub fn category_matches(text: &str, primary: Option<&str>, wanted: &str) -> bool {
    static FAMILIES: LazyLock<Vec<(&str, regex::Regex)>> = LazyLock::new(|| {
        crate::string_tracker_compat::LEGACY_PATTERNS
            .iter()
            .map(|(_, pattern, family, _, _)| {
                (
                    *family,
                    regex::Regex::new(pattern).expect("tracker pattern"),
                )
            })
            .collect()
    });
    let wanted = wanted.trim();
    if primary.is_some_and(|label| label.eq_ignore_ascii_case(wanted)) {
        return true;
    }
    if wanted.eq_ignore_ascii_case("network")
        && matches!(primary, Some("URL" | "IP Address" | "Email"))
    {
        return true;
    }
    if wanted.eq_ignore_ascii_case("path") && primary == Some("File Path") {
        return true;
    }
    FAMILIES
        .iter()
        .any(|(name, re)| name.eq_ignore_ascii_case(wanted) && re.is_match(text))
}
