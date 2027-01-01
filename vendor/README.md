# Vendored dependencies

Three crates.io crates are vendored here and selected by `[patch.crates-io]` in the root `Cargo.toml`.
The vendor tree is excluded from the published crate (see [Distribution scope](#distribution-scope)).

| Crate | Local changes | Why it is vendored |
| --- | --- | --- |
| `rmcp` 3.17.1 | [`rmcp-3.17.1.patch`](rmcp-3.17.1.patch) | Drops the build script that installs Git hooks; protocol fixes |
| `yara-x` 1.25.0 | [`yara-x-1.25.0.patch`](yara-x-1.25.0.patch) | Wasmtime 50.0.5, default RSA key size bounds |
| `libz-sys` 1.1.33 | none to the source; adds `tests/` | Pins the reviewed native zlib source that the build links |

The crates' own lockfiles, original manifests, VCS metadata, integration tests and benchmarks are omitted.

## rmcp

- [crates.io archive](https://static.crates.io/crates/rmcp/rmcp-3.17.1.crate), SHA-256
  `1926ae6175835d2965f93664808b54539fee7e5a9a788369c3d23e7424627739`, from
  [upstream commit `07b4ea9`](https://github.com/modelcontextprotocol/rust-sdk/tree/07b4ea9142046aa33d202ec3bc5a86ab64b606ce/crates/rmcp).
- License: [Apache-2.0](rmcp-3.17.1/LICENSE). The container image includes it as `LICENSE.rmcp`.

The [local patch](rmcp-3.17.1.patch) disables the Git-hook installer, removes entries for omitted upstream integration
tests, separates the tool and prompt pagination flags and reads each one before the request is dispatched, checks
JSON-RPC error codes against the original decimal digits, preserves the scanner's diagnostic when an initialized
notification precedes initialization, holds a session against store restores while a DELETE removes it and reports a
failed store delete to the DELETE and to requests waiting on it, and waits for a terminated worker's handle to be
removed, for at most a second, before restoring its session again. After its two restores, a request answers 503 with
`Retry-After` if the store still holds the session, or if the store has no saved copy but a worker stays listed through
another wait of at most a second for a terminated handle's removal, because that worker may be live. It answers 404 only
when a DELETE removed the session or neither the store nor the session manager still has it. That last check reads the
store itself, also after joining another request's restore, and starts no worker; a request with a live worker that
waited on it, or on a restore that found no saved state, still uses that worker, and a restore that finds no saved state
but a listed worker reports the session available, while a failed or timed-out lookup for that worker gives the
restoring request, and restores waiting on it, a retryable 503, so that 503 does not prove saved state exists. A request
with a live worker gives up only when what it waited on was a DELETE that removed the session (404) or a restore or
DELETE that failed, including one ended early (500). The message envelope decodes the error before untagged dispatch,
and `ErrorCode` uses serde_json's `raw_value` protocol to validate the original JSON number. If an outer untagged
wrapper has already buffered the message, only integer tokens are accepted.

Chrono is optional upstream, and the scanner leaves it out by disabling the default features.

## yara-x

- [crates.io archive](https://static.crates.io/crates/yara-x/yara-x-1.25.0.crate), SHA-256
  `d30e5eb248d64f2aa48286bfdcfeca2510d090c57ee9a874c80165cbce9289a6`, from
  [upstream commit `ae2d365`](https://github.com/VirusTotal/yara-x/tree/ae2d36586f36726d268d634437ec23c701d941f2/lib).
- License: [BSD-3-Clause](yara-x-1.25.0/LICENSE), taken from the upstream commit because the archive omits it. The
  container image includes it as `LICENSE.yara-x`.

The [local patch](yara-x-1.25.0.patch) does the following:

- It raises the Wasmtime requirement from 48.0.10 to 50.0.5.
- It keeps the default RSA modulus bounds of the `rsa` crate, so public keys under 1024 bits are rejected. Upstream
  accepts them.
- It builds from the protobuf bindings shipped in the archive. Regenerating them is opt-in through
  `generate-proto-code`.

The RSA code only verifies signatures with public keys. `scripts/check-rsa-exception.py` pins the RSA version, its
callers and the hash of the verification source. The `ci/yara-crypto-compat` harness runs the vendored crypto
modules against OpenSSL vectors. The CodeQL matches reviewed in this source are described in
[docs/CODEQL_REVIEWED_FINDINGS.md](../docs/CODEQL_REVIEWED_FINDINGS.md).

## libz-sys

- [crates.io archive](https://static.crates.io/crates/libz-sys/libz-sys-1.1.33.crate), SHA-256
  `fee3f59f4321dab0c78d828942e7aa09d0bd8ad6e78a501977e6bf3d02938045`, which bundles
  [zlib 1.4](https://github.com/madler/zlib/releases/tag/v1.4).
- Licenses: [Apache-2.0](libz-sys-1.1.33/LICENSE-APACHE) or [MIT](libz-sys-1.1.33/LICENSE-MIT).

A package scan cannot see which native zlib a binary links, so the source is pinned here. zlib 1.4 contains the
upstream fix for CVE-2026-85091 in `gz_write`. `make native-zlib-check` checks the source hashes, checks that the
Docker build sets `LIBZ_SYS_STATIC=1` (otherwise the builder's system zlib could be linked), and runs an
AddressSanitizer regression for that bug against the bundled C files.

## Distribution scope

The overrides apply to source builds of this repository, release binaries and container images. Cargo does not
propagate a root `[patch.crates-io]` to consumers of a published library, and the package `include` list leaves the
vendor tree out. The `threatflux-file-scanner` package on crates.io therefore resolves the upstream crates: YARA-X
with Wasmtime 48, and the native zlib that its build environment selects. A library consumer that needs this
repository's exact graph must add its own top-level patches.

## Updating or removing an override

- Drop `yara-x` once a published release requires a Wasmtime version with the same security fixes, and `rmcp` once a
  release contains the protocol fixes and no longer installs Git hooks.
- Refresh `Cargo.lock`, then run `make security-audit deny codeql-review-check`, the YARA crypto harness and the MCP
  tests.
- Update the archive hash and commit above, the patch file, and the versions pinned in `scripts/check-*.py`,
  `.github/codeql-reviewed-findings.json` and the `Dockerfile` license copies.
- Update the other paths that name the vendored directory: both `LICENSE.rmcp` packaging steps in
  `.github/workflows/release.yml` (the Unix `cp` and the Windows `Copy-Item`), and the `vendor/rmcp-<version>/**` and
  `vendor/rmcp-<version>.patch` entries in `.gitattributes`. Keep the old patch file's `.gitattributes` entry.

## Earlier patches

The other `.patch` files are the exact local changes of versions that are no longer selected. The patched sources are
in Git history.
