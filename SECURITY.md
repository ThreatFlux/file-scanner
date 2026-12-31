# Security Policy

## Supported Versions

Security fixes are released in a new version. Only the latest release is supported:

| Version         | Supported |
| --------------- | --------- |
| Latest release  | Yes       |
| Older releases  | No        |

## Reporting a Vulnerability

Please report security vulnerabilities by creating a
[security advisory](https://github.com/ThreatFlux/file-scanner/security/advisories/new) in this repository.

**Please do not report security vulnerabilities through public GitHub issues.**

If you prefer to submit via email, please send your report to <security@threatflux.com>.

### What to Include

Please include the following details in your report:

- Type of issue (e.g., buffer overflow, path traversal, etc.)
- Full paths of source file(s) related to the manifestation of the issue
- The location of the affected source code (tag/branch/commit or direct URL)
- Any special configuration required to reproduce the issue
- Step-by-step instructions to reproduce the issue
- Proof-of-concept or exploit code (if possible)
- Impact of the issue, including how an attacker might exploit the issue

### Response Timeline

- **Initial Response**: Within 48 hours
- **Assessment**: Within 1 week
- **Patch Development**: Varies based on complexity
- **Public Disclosure**: After patch is available

## Security Best Practices

When using file-scanner:

1. **Input Validation**: Always validate file paths before scanning
2. **Resource Limits**: Set appropriate limits for large files
3. **Sandboxing**: Run in containers or VMs when scanning untrusted files
4. **Access Control**: Limit file system access to necessary directories
5. **Updates**: Keep the scanner updated to the latest version

[SECURITY_CONSIDERATIONS.md](SECURITY_CONSIDERATIONS.md) has the details, including the limits in the code and how to
run the MCP server.

## Security Features

The file-scanner includes several security features:

- Scanned files are never executed
- The MCP server can be confined to chosen directories or files (`--allow-root`, `--allow-file`)
- Reads, archive expansion and tool output are bounded
- The scanner itself is written in Rust

## Dependencies

We regularly update dependencies to patch known vulnerabilities. Check the locked dependencies against the RustSec
database with:

```bash
cargo audit
```

CI runs `cargo audit` and `cargo deny` with no advisory exceptions. The vendored dependencies and their local patches
are described in [vendor/README.md](vendor/README.md).

### Known scanner findings

- `test_npm_packages/` holds a published Express 5.1.0 package as sample input for the npm analyzer. Its
  `package.json` names old development dependencies such as `morgan` 1.10.0, which vulnerability scanners report. The
  sample is only read as data: nothing in it is installed or run, and it is not part of the crate or the container
  image.
- Nine CodeQL results in the vendored YARA-X source are reviewed false positives. See
  [docs/CODEQL_REVIEWED_FINDINGS.md](docs/CODEQL_REVIEWED_FINDINGS.md).

## Acknowledgments

We appreciate responsible disclosure of security vulnerabilities. Contributors who report valid security
issues will be acknowledged in our releases (unless they prefer to remain anonymous).
