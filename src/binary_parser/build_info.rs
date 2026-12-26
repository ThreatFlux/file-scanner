//! Bounded parsing of the inline Go 1.18+ build record (debug/buildinfo).
//! Module names and revisions are claims made by the file, never trust anchors.

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct BuildIdentity {
    pub language: String,
    pub product: String,
    pub compiler: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub command: String,
    pub version: Option<String>,
    pub repository: Option<String>,
    pub revision: Option<String>,
    pub modified: Option<bool>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub vcs_time: Option<String>,
    pub build_date: Option<String>,
    pub source: String,
    /// Relative to the selected thin image.
    pub offset: usize,
}

const MAGIC: &[u8] = b"\xff Go buildinf:";
const MOD_START: &[u8] = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6";
const MOD_END: &[u8] = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";

fn length_prefixed<'a>(data: &mut &'a [u8], limit: usize) -> Option<&'a [u8]> {
    // Four varint bytes already exceed both bounds.
    let mut len = 0usize;
    for shift in [0, 7, 14, 21] {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        len |= usize::from(byte & 0x7f) << shift;
        if len > limit {
            return None;
        }
        if byte & 0x80 == 0 {
            let (value, rest) = data.split_at_checked(len)?;
            *data = rest;
            return Some(value);
        }
    }
    None
}

fn field(s: &str) -> Option<String> {
    (!s.is_empty() && s.len() <= 256 && s.bytes().all(|c| c.is_ascii_graphic()))
        .then(|| s.to_owned())
}

fn inline_fields(data: &[u8]) -> Option<(String, &str)> {
    if !matches!(data.get(14)?, 4 | 8) || !matches!(data.get(15)?, 2 | 3) {
        return None;
    }
    let mut data = data.get(32..)?;
    let compiler = field(std::str::from_utf8(length_prefixed(&mut data, 128)?).ok()?)?;
    if !compiler.starts_with("go1.") {
        return None;
    }
    let module_data = length_prefixed(&mut data, 4 << 20)?
        .strip_prefix(MOD_START)?
        .strip_suffix(MOD_END)?;
    Some((compiler, std::str::from_utf8(module_data).ok()?))
}

fn parse_record(offset: usize, data: &[u8]) -> Option<BuildIdentity> {
    let (compiler, module_data) = inline_fields(data)?;
    let mut lines = module_data.lines();
    let command = field(lines.next()?.strip_prefix("path\t")?)?;
    let mut identity = BuildIdentity {
        product: command.rsplit('/').next().unwrap_or(&command).to_owned(),
        language: "Go".into(),
        compiler,
        module: None,
        command,
        version: None,
        repository: None,
        revision: None,
        modified: None,
        os: None,
        arch: None,
        vcs_time: None,
        build_date: None,
        source: "embedded_go_buildinfo".into(),
        offset,
    };
    // Go programs built from individual files may have no main module.
    // Dispatch by record type so their first build setting is retained.
    for line in lines {
        if let Some(main) = line.strip_prefix("mod\t") {
            let mut parts = main.split('\t');
            let module = field(parts.next()?)?;
            identity.repository = repository_name(&module);
            identity.module = Some(module);
            identity.version = parts.next().and_then(field).filter(|s| s != "(devel)");
        } else if let Some((key, value)) =
            line.strip_prefix("build\t").and_then(|s| s.split_once('='))
        {
            apply_setting(&mut identity, key, value);
        }
    }
    Some(identity)
}

fn repository_name(module: &str) -> Option<String> {
    module.strip_prefix("github.com/").and_then(|path| {
        let mut parts = path.split('/');
        let (owner, repo) = (parts.next()?, parts.next()?);
        [owner, repo]
            .iter()
            .all(|s| {
                !s.is_empty()
                    && *s != "."
                    && *s != ".."
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            })
            .then(|| format!("github.com/{owner}/{repo}"))
    })
}

fn linker_date(value: &str) -> Option<String> {
    value
        .trim_matches('"')
        .split_ascii_whitespace()
        .find_map(|flag| {
            let (_, date) = flag.split_once(".Date=")?;
            (date.len() == 10 && date.bytes().all(|c| c.is_ascii_digit() || c == b'-'))
                .then(|| date.to_owned())
        })
}

fn apply_setting(identity: &mut BuildIdentity, key: &str, value: &str) {
    match key {
        "vcs.revision"
            if matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            identity.revision = field(value);
        }
        "vcs.modified" => identity.modified = value.parse().ok(),
        "GOOS" => identity.os = field(value),
        "GOARCH" => identity.arch = field(value),
        "vcs.time" => identity.vcs_time = field(value),
        "-ldflags" => identity.build_date = linker_date(value),
        _ => {}
    }
}

pub(super) fn read_go_build(bytes: &[u8]) -> Option<BuildIdentity> {
    // Only aligned headers are candidates. Cap failed parses even on crafted inputs.
    bytes
        .as_chunks::<16>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, chunk)| chunk.starts_with(MAGIC))
        .take(4)
        .find_map(|(index, _)| parse_record(index * 16, &bytes[index * 16..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_command_without_module_preserves_first_build_setting() {
        let mut data = MAGIC.to_vec();
        data.extend([8, 2]);
        data.resize(32, 0);
        data.extend(b"\x08go1.26.1");
        let body = b"path\tcommand-line-arguments\nbuild\tGOOS=linux\nbuild\tGOARCH=amd64\n";
        data.push(u8::try_from(body.len() + 32).unwrap());
        data.extend(MOD_START);
        data.extend(body);
        data.extend(MOD_END);
        let build = read_go_build(&data).unwrap();
        assert_eq!(build.os.as_deref(), Some("linux"));
        assert_eq!(build.arch.as_deref(), Some("amd64"));
        assert!(build.repository.is_none() && build.version.is_none());
    }

    #[test]
    fn parses_multibyte_go_records_with_build_and_revision_settings() {
        let revision = "a1".repeat(20);
        let timestamp = "2026-03-26T11:00:00Z";
        let body = format!(
            "path\tgithub.com/acme/app\nbuild\tvcs.revision={revision}\n\
             build\tvcs.modified=false\nbuild\tvcs.time={timestamp}\n\
             build\t-ldflags=\"-s -X main.Date=2026-03-26\"\n"
        );
        let len = body.len() + MOD_START.len() + MOD_END.len();
        assert!((128..16384).contains(&len));
        let mut data = MAGIC.to_vec();
        data.extend([8, 2]);
        data.resize(32, 0);
        data.extend(b"\x08go1.26.1");
        data.extend([
            u8::try_from(len & 127).unwrap() | 128,
            u8::try_from(len >> 7).unwrap(),
        ]);
        data.extend(MOD_START);
        data.extend(body.as_bytes());
        data.extend(MOD_END);
        let build = read_go_build(&data).unwrap();
        assert_eq!(build.revision, Some(revision));
        assert_eq!(build.modified, Some(false));
        assert_eq!(build.vcs_time.as_deref(), Some(timestamp));
        assert_eq!(build.build_date.as_deref(), Some("2026-03-26"));
        data[33] = b'x';
        assert!(read_go_build(&data).is_none());
        data[33] = b'g';
        data[15] = 0;
        assert!(read_go_build(&data).is_none());
    }

    #[test]
    fn parses_inline_metadata_and_rejects_incomplete_records() {
        let mut data = MAGIC.to_vec();
        data.extend([8, 2]);
        data.resize(32, 0);
        data.extend(b"\x08go1.26.1");
        let body = b"path\tgithub.com/acme/app/cmd/x\nmod\tgithub.com/acme/app\tv1.2.3\t\nbuild\tGOOS=linux\n";
        data.push(u8::try_from(body.len() + 32).unwrap());
        data.extend(MOD_START);
        data.extend(body);
        data.extend(MOD_END);
        let build = read_go_build(&data).unwrap();
        assert_eq!(build.repository.as_deref(), Some("github.com/acme/app"));
        assert_eq!(build.version.as_deref(), Some("v1.2.3"));
        assert_eq!(build.os.as_deref(), Some("linux"));
        for len in 0..data.len() {
            assert!(read_go_build(&data[..len]).is_none());
        }
        data[32..36].fill(0xff);
        assert!(read_go_build(&data).is_none());
    }
}
