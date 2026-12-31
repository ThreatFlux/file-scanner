# Active vendored dependencies

- **RMCP 3.17.1** comes from the [crates.io archive](https://static.crates.io/crates/rmcp/rmcp-3.17.1.crate) at [upstream commit `07b4ea9`](https://github.com/modelcontextprotocol/rust-sdk/tree/07b4ea9142046aa33d202ec3bc5a86ab64b606ce/crates/rmcp). Its archive SHA-256 is `1926ae6175835d2965f93664808b54539fee7e5a9a788369c3d23e7424627739`. Chrono is optional upstream and the scanner disables it with the default features. The [local patch](rmcp-3.17.1.patch) disables the Git-hook installer, removes entries for omitted upstream integration tests, separates the tool and prompt pagination flags, checks JSON-RPC error codes against the original decimal digits, and preserves the scanner’s diagnostic when an initialized notification precedes initialization. The envelope decodes the error before untagged dispatch. ErrorCode uses serde_json’s raw_value protocol to validate the original JSON number. If an outer untagged wrapper has already buffered the message, only integer tokens are accepted.
- **YARA-X 1.25.0** comes from the [crates.io archive](https://static.crates.io/crates/yara-x/yara-x-1.25.0.crate) at [upstream commit `ae2d365`](https://github.com/VirusTotal/yara-x/tree/ae2d36586f36726d268d634437ec23c701d941f2/lib). Its archive SHA-256 is `d30e5eb248d64f2aa48286bfdcfeca2510d090c57ee9a874c80165cbce9289a6`. The [local patch](yara-x-1.25.0.patch) retains the shipped protobuf bindings, Wasmtime 50.0.5 and the default RSA modulus bounds. It preserves the upstream DSA precision validation and Postcard migration. The CodeQL policy binds nine verified findings to the native analysis, preserves the raw report and keeps the YARA-X 1.24 tuples as historical evidence.

# Historical rmcp 3.11.0 Chrono patch

Repository-built binaries and containers use the official rmcp 3.11.0 source
with the optional Chrono changes proposed upstream. The scanner explicitly
enables the SDK's existing server, macros, base64, stdio and Streamable HTTP
features. Tests additionally enable the client. The scanner uses neither of
the two annotation builders that take a Chrono timestamp.

- [Official crate archive](https://static.crates.io/crates/rmcp/rmcp-3.11.0.crate)
  SHA-256 `391f153431ab68664d946513ea0cb3edbca78eaf99c5a983036cacab6220d85b`,
  verified against [crates.io](https://index.crates.io/rm/cp/rmcp).
- [Released source](https://github.com/modelcontextprotocol/rust-sdk/tree/165f8fd514afb8f6d1be3e86260ee9abfce58541/crates/rmcp)
  and [Apache-2.0 license](rmcp-3.17.1/LICENSE). The binary archives and
  container include the license as `LICENSE.rmcp`.
- [Upstream change](https://github.com/modelcontextprotocol/rust-sdk/pull/1474)
  at `9043cdfa8694d83bf506c2f3eb0313ec173edd7e`. The library changes come
  from that diff. The normalized Cargo manifest carries the same dependency
  and feature changes.
- [Exact local diff](rmcp-3.11.0.patch). The archive's private lockfile,
  original workspace manifest, VCS metadata and integration test suite are
  omitted. The SDK's library unit tests are retained. The build script is
  disabled and omitted because it installs Git hooks inside a checkout.

The CodeQL source inventory includes the unchanged upstream authentication
transport file because two unit tests contain a certificate error message.
That transport is feature-gated and the scanner does not enable it.

The SDK clock uses Jiff. The backport preserves timestamp and duration
formatting, the protocol data model, and both MCP transports. The scanner
also selects published string-analysis 1.0.0 and threat-detection 0.3.0 to
remove Chrono from its locked dependency graph.

Remove this override and its vendor files once a published stable rmcp version
can be selected without Chrono and the locked graph, hosted MCP tests, and
release and container SBOMs verify the replacement.

# Historical YARA-X 1.24 runtime and verification patch

Repository builds use the released YARA-X 1.24.0 source with Wasmtime 50.0.3
and stable RSA 0.10.0. The patch preserves the public key decoder's default
RSA modulus limits, including its 1024-bit minimum. The hosted crypto harness
checks those bounds and retains the existing OpenSSL verification vectors.

- [Official crate archive](https://static.crates.io/crates/yara-x/yara-x-1.24.0.crate)
  SHA-256 `46490aa1d13df1247f106e9620f4221fc8a13b351a9aeef5a34a9b0eaafd78cb`.
- [Released source](https://github.com/VirusTotal/yara-x/tree/ff2052503a06d660e71fb5acac4d4c43334c4b86/lib)
  and [BSD-3-Clause license](yara-x-1.25.0/LICENSE) from that exact commit.
  Binary archives and containers include the license as `LICENSE.yara-x`.
- [Exact local diff](yara-x-1.24.0.patch). The vendor excludes the upstream
  private lockfile, workspace manifest, VCS metadata, top-level integration
  tests and benches. The source, build script and bundled assets are retained.
  Default builds use the shipped protobuf sources. Module documentation
  generation opts into the protobuf generator.

The CodeQL inventory binds the new version's source and dependency hashes.
The nine approved matches come from native analysis 2223686152. They cover
the public TLSH checksum and bucket constants for ELF similarity and the
certificate display thumbprint. The built-in signature and chain verification
paths do not consume the thumbprint. Custom rules can read the PE and optional
MSI metadata. Mach-O shares ASN.1 parsing and discards the thumbprint. The
historical analysis and all unmatched results are retained. [Native analysis](https://github.com/ThreatFlux/file-scanner/actions/runs/45004815602/job/137153917782)

The scanner selects the published threat-detection 0.3.0 crate. Its archive
SHA-256 is `d31a0389d4c7c1bc8cf35aa031df610b7c70cd4ec5f7bc0d31b77fac46f37740`.
All sixteen Rust files match the tagged source and invoke no RSA API. Its
YARA feature contributes the stable `pkcs1v15` feature while retaining the
shipped protobuf sources. [Published release](https://github.com/ThreatFlux/threatflux-threat-detection/releases/tag/v0.3.0)

Remove this override once a released stable YARA-X version supports the
required Wasmtime and RSA graph and equivalent verification behavior passes
the hosted checks.

# Historical YARA-X 1.23 runtime/crypto patch

The previous repository-built binaries and containers select the official YARA-X 1.23.0
source with Wasmtime 50.0.3 and stable RSA 0.10.0. The upstream manifest still
requires Wasmtime 48.0.8 and a prerelease RSA requirement. This explicit patch
changes the actual parent requirements instead of forcing lockfile transitives.

- Official archive SHA256: `e8a5ff1e1bb43734cc68f3ddc94646c9740c8c559d38fae559f0c79076f801db`.
- Verified against [the official sparse index](https://index.crates.io/ya/ra/yara-x) on 2026-11-12.
- Upstream commit: [`afe4585b12f56c698794dc80b3d28ddb87b56c0a`](https://github.com/VirusTotal/yara-x/tree/afe4585b12f56c698794dc80b3d28ddb87b56c0a/lib).
- The BSD-3-Clause license is retained from that exact upstream commit (the crate archive omits it); SHA256 `fdf05444c9178e662fa28810d94a1fa6ec32d7be798241c98094213317265880`. Upstream source/build assets are preserved.
- [Exact local diff](yara-x-1.23.0.patch): stable RSA 0.10 with its newly required
  `pkcs1v15` feature, Wasmtime 50.0.3, current `rsa::PublicKey` aliases, and the
  independent OpenSSL signature regression retained from the previous patch.
  Original workspace/lock/VCS metadata and benchmark declarations are omitted.

The vendored default features use the protobuf bindings shipped in the official
archive. All default modules and rule-compiler optimizations are enabled.
Build-time generation remains available through `generate-proto-code`; keeping
it opt-in removes the `yara-x-proto` and Chrono dependency path from normal
scanner builds, including the YARA dependency from the threat-detection crate.
The optional `generate-module-docs` feature enables both protobuf code
generation and `protoc` for module documentation builds.

YARA-X 1.23's global-linker implementation compiles against Wasmtime 50 without a
runtime source bridge. RSA 0.10 shares the current digest/PKCS8 generation, so
the old RSA 0.9-specific digest aliases are no longer needed. Only public-key
signature verification is present. The obsolete RUSTSEC-2023-0071 waiver is
removed; the source guard now requires stable 0.10, one YARA caller and no waiver.

The pinned feature-only producer is `threatflux-threat-detection` 0.2.6,
archive SHA256 `3bfc8941319d8f7ccfcccbbcdf489eb1a46bfa0daef0dd9b3c6d9550bd29d130`,
from source `c56256c56c787fb1ae0570c4e377805240deb5b2`. Its fifteen Rust files are
byte-identical to 0.2.5 and invoke no RSA API. Its optional stable RSA dependency
only enables `pkcs1v15` when the YARA engine is selected.

The historical 1.22 patch remains at [yara-x-1.22.0.patch](yara-x-1.22.0.patch),
and its complete source is preserved in Git history. The fixed public-key,
prefixed/unprefixed signatures and negative controls move unchanged to 1.23.
The isolated `ci/yara-crypto-compat` harness imports the actual reviewed ASN.1
and crypto modules and runs these independent vectors on hosted runners.

The sealed CodeQL policy retains exact rule/path/full-region/raw-message tuples,
source/caller inventories and fail-closed behavior. ELF/TLSH/ASN.1/Authenticode
call-path files are byte-identical to the prior review. The PE diff repairs
overflow and missing-metadata handling while keeping forensic hashing semantics.
The new path fixture is explicitly simulated; all historical native SARIF
evidence remains unchanged. Fresh native output is required before merge.

This root override affects repository binaries/containers, and does not propagate
to downstream crates.io consumers. Their parent graph remains upstream's graph.
Remove the vendor only after a published stable YARA release supports the desired
stable runtime/crypto graph and hosted native/signature/CodeQL parity passes.

# Temporary binary-analysis ZIP security patch

Superseded for repository builds on 2026-11-12 by published
`threatflux-binary-analysis` 0.3.2 (ZIP 9.5.1). A full source comparison verified
that its Java parser retains the reviewed fallible ZIP-name bridge. Its only
additional source changes are formatting, the CP437 archive-name regression,
the wasmparser range API migration with explicit bounds validation and tests,
and the equivalent `as_chunks` pattern iteration. The active root patch is
removed; the exact diff below remains for provenance.
Hosted archive, native and security checks validate the registry replacement.

The historical source directory `threatflux-binary-analysis-0.3.1/` was removed
from the tree on 2026-11-22. It held the crates.io 0.3.1 archive (upstream tag
`v0.3.1`, commit `64856368e7007d1292ad7b2603b8cd5ccd3dd7df`; archive SHA-256
below) with the diff below applied. No manifest selected it, and a comparison
with that upstream tag found no file that existed only in the copy: the manifest
and Java parser changes in the diff were its only differences. The ZIP fix is
upstream since `v0.3.2` (commit `bc036556bd4a3cc6487d52b06e38ea8709902bf1`),
which also added a CP437 entry-name regression test. The complete source of the
copy is preserved in this repository's Git history, last present in
`e5d08129be37cbcc5baece0e5a4ad10ecc51d624`.

The final consumer refresh selects published `threatflux-binary-analysis` 0.3.3,
archive SHA256 `eb4c328cb03697698d3cc7ee8e890364426c371409684c627565684f22408b39`,
from source `ea44848973abef0a67a5f2d1b0a4a7d156728b78`. All 56 Rust files are
byte-identical to the reviewed 0.3.2 archive; its normalized manifest changes
only its own package version. The historical patch remains unselected.

The then-current published `threatflux-binary-analysis` 0.3.1 required ZIP 8.6.0,
which is reported by RustSec advisories RUSTSEC-2026-0367, RUSTSEC-2026-0368 and
RUSTSEC-2026-0369. The root patch uses the exact published crate with ZIP 9.0.5
and the small necessary API migration. No additional advisory exceptions are
introduced. Its only ZIP caller is the Java/JAR metadata parser; it reads entry
names and sizes and never extracts files or writes archive paths to disk. This
patch removes the affected package version from the graph even though the
extraction-specific paths are not called here.

## Binary-analysis provenance and changes

- Artifact: [crates.io threatflux-binary-analysis 0.3.1](https://static.crates.io/crates/threatflux-binary-analysis/threatflux-binary-analysis-0.3.1.crate).
- SHA-256: `ac8769597acfe127518ffacbc8819c4f3ff8094241dd7ae7211502e008d79eb0`.
- Verified against the [official crates.io index](https://index.crates.io/th/re/threatflux-binary-analysis) on 2026-10-21.
- Upstream VCS commit: [`64856368e7007d1292ad7b2603b8cd5ccd3dd7df`](https://github.com/ThreatFlux/threatflux-binary-analysis/tree/64856368e7007d1292ad7b2603b8cd5ccd3dd7df).
- The vendored copy retained the MIT LICENSE, source, tests, examples and shipped documentation from the
  archive; it is now in Git history only (see above).
- Exact changes: [manifest and Java parser diff](threatflux-binary-analysis-0.3.1.patch).

The normalized Cargo manifest bumps normal and development ZIP dependencies
from 8.6.0 to 9.0.5. Java parsing propagates invalid entry-name errors; Java
format detection treats invalid names as nonmatching. ZIP 9 returns a fallible
`Cow<str>` name, so the parser borrows the decoded name when copying it into the
bounded output. No extraction or filesystem behavior is added. The package's
Cargo.lock, original manifest and VCS metadata are omitted from the vendor copy.

All six existing Java parser unit regressions passed against this ZIP 9.0.5
patch in an isolated copy: ordinary JAR identification, generic ZIP rejection,
truncated or invalid Java headers, forged archive entry counts and two EOCD
comment-signature cases. The root compilation and archive integration tests
provide additional coverage with the full application feature set.

As with YARA-X, the root patch affects repository-built binaries/containers and
is not inherited by crates.io library consumers. Remove this override once a
published stable binary-analysis release requires a fixed stable ZIP version;
refresh the lockfile, audit/deny and rerun Java/archive regressions. The public
crate can resolve the unpatched upstream ZIP dependency until that happens.

# Reviewed stable libz-sys and zlib source

The active native override now contains the unmodified official `libz-sys`
1.1.33 source and bundled stable zlib 1.4, released upstream 2026-11-05. Its
`gz_write` error path contains the complete input reset from the previous
CVE-2026-85091 backport, plus upstream's later fixes. The exact native build
script is unchanged from the reviewed 1.1.31 wrapper; the CRC diff adds an
explicit integer cast. No local C edit is needed on this release.

- [Official 1.1.33 crate](https://static.crates.io/crates/libz-sys/libz-sys-1.1.33.crate),
  SHA256 `fee3f59f4321dab0c78d828942e7aa09d0bd8ad6e78a501977e6bf3d02938045`,
  verified against the official sparse index on 2026-11-12.
- [Upstream zlib 1.4 release](https://github.com/madler/zlib/releases/tag/v1.4).
- Original wrapper/native licenses and bundled source are preserved; Cargo
  workspace/lock/VCS metadata are omitted as in the previous override.
- The prior [exact security backport](libz-sys-1.1.31.patch) remains for
  historical provenance; complete prior sources remain in Git history.

The unchanged AddressSanitizer nonblocking-gzwrite regression moves with the
new source, and hosted checks compile the actual bundled C files. Its historical
negative control against pristine 1.1.30 detected the absent security fix. The
source guard now pins the actual 1.1.33 manifest/build/header/CRC/gzip hashes,
requires the local native source and retains `LIBZ_SYS_STATIC=1` before the
production build. Fresh hosted native and archive/container parity is required.

This source override continues to affect repository binaries/containers only.
Downstream library users must independently select an appropriate native source
and build configuration; root Cargo patches do not propagate to consumers.
