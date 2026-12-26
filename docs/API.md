# Rust and HTTP API

This page covers two programmatic interfaces: the Rust library, and the REST helper routes served next to
the MCP endpoint. For the MCP tools themselves, see [MCP.md](MCP.md).

## Rust library

The package is `threatflux-file-scanner`. The library is imported as `file_scanner`, and the installed
binary is `file-scanner`. The unrelated `file-scanner` crate on crates.io is not this project.

The examples below use items that are in release 0.4.0 and later, and not in older releases (`scan_strings`,
`scan_bytes`, `calculate_sha256_only`, the `rule_path`, `max_files` and `timeout_seconds` fields of
`YaraScanRequest`, `files_matched`, `StateConfig`, `with_config` and `HttpConfig`). The crate is not on
crates.io yet, so no version requirement resolves to it: depend on the repository, pinned to a release tag
(`tag = "v0.4.0"` or later). Without a tag, the git dependency resolves the default branch. A dependent build
also does not apply this repository's `[patch.crates-io]` entries, which Cargo ignores outside the workspace root;
that build was not tried here.

```toml
[dependencies]
threatflux-file-scanner = { git = "https://github.com/ThreatFlux/file-scanner" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
anyhow = "1"
```

The crate has no Cargo features. It is not published on crates.io, so docs.rs has no page for it. Build the
documentation of every public item from a checkout with `cargo doc --lib --no-deps --open`; the page opens at
`target/doc/file_scanner/index.html`. The library is the code the binary is built from, so
its surface is large and has changed between releases: pin the version you test against.

### Modules

All modules are public. The ones most programs need:

| Module | What it has |
|--------|-------------|
| `metadata` | `FileMetadata`: size, timestamps, permissions, hashes and the optional analysis sections. |
| `hash` | `calculate_all_hashes`, `calculate_sha256_only`, `calculate_md5`; `Hashes`. |
| `strings` | `extract_strings`, `scan_strings`, `scan_bytes`; `ExtractedStrings`, `StringScan`. |
| `signature` | `verify_signature`; `SignatureInfo`. |
| `binary_parser`, `entropy_analysis`, `threat_detection`, `behavioral_analysis` | The analyses behind the CLI flags. |
| `deb_analysis` | `analyze_deb_package(&Path)` returns a `Result<DebAnalysis>` for a local Debian binary package. |
| `cargo_analysis` | `analyze_cargo_package(&Path)` returns a `Result<CargoAnalysis>` for a local Rust crate. |
| `package_payload` | `PayloadScanner` applies bounded checks to complete in-memory files. Call `finish()` for a `PayloadReport`. |
| `npm_analysis` | `analyze_npm_package(&Path)`. |
| `python_analysis` | `analyze_python_package`. |
| `java_analysis` | Java archive and class file analysis. |
| `mcp_server` | `FileScannerMcp` (the handler), tool request and result types, `analyze_file_llm`, `yara_scan_files`. |
| `mcp_transport` | `McpTransportServer`, with `run_stdio` and `run_http`; `HttpConfig`. |

### Scan a file

```rust
use std::path::Path;

use file_scanner::metadata::FileMetadata;
use file_scanner::strings::extract_strings;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let path = Path::new("/bin/ls");

    let mut meta = FileMetadata::new(path)?;
    meta.extract_basic_info()?;
    meta.calculate_hashes().await?;
    println!("{} bytes, sha256 {}", meta.file_size, meta.hashes.as_ref().unwrap().sha256);

    let strings = extract_strings(path, 6)?;
    println!("{} strings, {} unique", strings.total_count, strings.unique_count);
    Ok(())
}
```

Output on a macOS `/bin/ls`:

```text
252512 bytes, sha256 a7a0dcb6...
972 strings, 310 unique
```

`extract_strings` keeps at most 1000 strings per kind, which is what the command line prints. Use
`scan_strings` for exact counts.

### The digest and YARA scan used by the tools

```rust
use file_scanner::mcp_server::{
    analyze_file_llm, yara_scan_files, LlmFileAnalysisRequest, YaraScanRequest,
};

async fn digest_and_scan() -> anyhow::Result<()> {
    let digest = analyze_file_llm(LlmFileAnalysisRequest {
        file_path: "/bin/ls".into(),
        token_limit: None,
        min_string_length: None,
        max_strings: Some(20),
        max_imports: None,
        max_opcodes: None,
        hex_pattern_size: None,
        suggest_yara_rule: Some(true),
    })
    .await?;
    println!("{} key strings", digest.key_strings.len());

    let scan = yara_scan_files(YaraScanRequest {
        path: "/usr/bin".into(),
        yara_rule: r#"rule has_usage { strings: $a = "usage" nocase condition: $a }"#.into(),
        rule_path: None,
        recursive: Some(false),
        max_file_size: None,
        detailed_matches: Some(false),
        max_files: Some(200),
        timeout_seconds: Some(30),
    })
    .await?;
    println!("{} of {} files matched", scan.files_matched, scan.total_files_scanned);
    Ok(())
}
```

Output:

```text
20 key strings
147 of 200 files matched
```

These two functions use a fresh handler with default state: no path scope, no shared cache.

### Package analysis

```rust
use std::path::Path;
use file_scanner::npm_analysis::analyze_npm_package;

fn check() -> anyhow::Result<()> {
    // A package directory, a package.json, a package-lock.json or an npm tarball.
    let report = analyze_npm_package(Path::new("./some-package"))?;
    println!("{}", report.package_info.name);
    Ok(())
}
```

A path that is none of those returns an error that says what to pass.

### Serve MCP from your own program

```rust
use file_scanner::mcp_server::state::StateConfig;
use file_scanner::mcp_transport::McpTransportServer;

async fn serve() -> anyhow::Result<()> {
    let config = StateConfig {
        allow_roots: vec!["/srv/samples".into()],
        ..StateConfig::from_env()
    };
    McpTransportServer::with_config(config).run_stdio().await
}
```

With `allow_roots` set, the `FileScannerMcp` methods that take a path (`analyze_file`, `analyze_npm_package`,
`analyze_python_package`, `yara_scan_file`, `llm_analyze_file`, `analyze_java_file`) and `ServerState::file_sha256`
refuse a path outside the roots, or a link that leaves them, with the same message as the tools;
`ServerState::path_policy()` returns the policy. Without roots nothing changes. The detached-signature helpers are
`file_scanner::signature::verify_signature` (unchanged), `verify_signature_with`, `SideFile` and
`PathPolicy::side_file`.

`run_stdio` writes only JSON-RPC to stdout and prints its banner on stderr. `run_http(HttpConfig { .. })`
serves Streamable HTTP and the REST routes below; `HttpConfig::default()` binds `127.0.0.1:3000` with no
token.

The examples above were compiled and run against the library at this revision (not against a release older than 0.4.0).

## REST helper routes

`mcp-http` serves a few plain HTTP routes on the same address as `/mcp`. They exist for scripts and for
looking at the caches. They are protected by the same Host and Origin checks, and by the bearer token when
one is set. Only `/health` is open without the token.

| Route | Method | Purpose |
|-------|--------|---------|
| `/health` | GET | `{"status":"ok","service":"file-scanner-mcp","version":"...","transports":["streamable-http"]}` |
| `/api/info` | GET | Route list, version and uptime. |
| `/api-docs/openapi.json` | GET | OpenAPI 3.1 description of these routes. |
| `/initialize` | POST | The bare `initialize` result (version, server info, instructions); opens no session. |
| `/tools/list` | POST | The tool list in an envelope: `{"jsonrpc", "result": {"tools": [...]}}`. |
| `/tools/call` | POST | Call one tool; returns the bare result. Body: `{"name": "...", "arguments": {...}}`. |
| `/cache/stats`, `/cache/list` | GET | What the analysis cache holds. |
| `/cache/search`, `/cache/clear` | POST | Search the cache; empty it (the scope is described below the table). |
| `/strings/stats` | GET | Statistics of the tracked strings. |
| `/strings/search`, `/strings/details`, `/strings/related`, `/strings/filter` | POST | Query the string index. `/strings/details` answers 404 `{"error":"String not found"}` for an unknown string. |

`/cache/clear` takes the scope `all` (default), `analysis` or `strings`, as `?scope=` or a JSON body
`{"scope": "analysis"}`; a bad body, an unknown scope or two different scopes is a 400 and clears nothing.

Example, with a token and a path scope set:

```bash
curl -s -X POST http://127.0.0.1:3000/tools/call \
  -H "Authorization: Bearer $FILE_SCANNER_AUTH_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"read_hex","arguments":{"file_path":"/srv/samples/note.txt","length":8}}'
```

```json
{"resultType":"complete","content":[{"type":"text","text":"{\"file_path\":\"/srv/samples/note.txt\",\"offset\":0,
...\"total_bytes\":35,\"lines\":[\"00000000  68 65 6c 6c 6f 20 73 63  |hello sc|\"],\"next_offset\":8}"}],
 "isError":false}
```

REST calls run at most 16 at a time and time out after 120 seconds. The `--allow-root` scope applies to
them as it does to MCP calls: `/tools/call` refuses paths outside the roots, and `/cache/list`, `/cache/search`,
`/strings/search`, `/strings/details`, `/strings/related`, `/strings/filter` and `/strings/stats` show only entries and
strings of files inside a root. The cache routes print each entry's canonical path (symlinks and `..` resolved) in
`file_path`, in `tool_args` and in any result string equal to the stored path, and `file_path_pattern` matches the
printed path. The analysis history is shared by every server that uses the same cache directory, so a rooted server
filters it by stored path. Counts and sizes are not filtered: `/cache/stats` and the totals in `/strings/stats` and
`/strings/filter` include entries of files outside the roots and name no path. For anything that needs a session or
streaming, use `/mcp`.
