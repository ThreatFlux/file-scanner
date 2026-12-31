# Reviewed CodeQL false positives

CodeQL runs every configured query over the application and the vendored source. Nine of its results in the vendored
YARA-X 1.25.0 are reviewed false positives and are left out of the upload to GitHub. Every other result, including
all first-party ones, is uploaded.

## The nine findings

All paths are relative to `vendor/yara-x-1.25.0`.

| Rule | File | Lines |
| --- | --- | --- |
| `rust/hard-coded-cryptographic-value` | `src/modules/elf/tlsh/helper.rs` | 9 to 26 |
| `rust/hard-coded-cryptographic-value` | `src/modules/elf/tlsh/mod.rs` | 302, 327, 335, 343, 351, 359, 367 |
| `rust/weak-sensitive-data-hashing` | `src/modules/utils/asn1.rs` | 254 |

**TLSH constants.** The helper table is the Pearson permutation, and the seven parameters select a checksum or a
bucket. They match the official TLSH algorithm and are used only to compute the ELF `telfhash` from symbol names.
They are not secrets or salts, and changing them would break compatibility with other TLSH output. The call path is
`elf::telfhash`, `TlshBuilder::update`, `pearson_hash`.

**Certificate thumbprint.** The thumbprint identifies a certificate in PE metadata, and in the optional MSI module.
Custom rules can read it. The Mach-O module shares the ASN.1 parsing and discards the thumbprint. Signature and
certificate chain checks (`verify_signer_info`, `CertificateChain::verify`) use the certificate contents, public keys
and signatures, never the thumbprint. Embedded chain verification does not claim operating-system root trust.

References: [TLSH source](https://github.com/trendmicro/tlsh/blob/master/src/tlsh_impl.cpp),
[YARA-X ELF module](https://virustotal.github.io/yara-x/docs/modules/elf/),
[YARA-X PE module](https://virustotal.github.io/yara-x/docs/modules/pe/).

## How the policy works

`.github/codeql-reviewed-findings.json` records the exact rule ID, path, source region, message and justification of
each finding. `scripts/codeql-reviewed-findings.py` applies it after the analysis in `security.yml`:

- A result is left out only when it matches one of the nine entries exactly. A duplicate match is an error.
- A missing `endLine` counts as `startLine`, as [SARIF 2.1.0 section 3.30.7][region-default] requires. CodeQL omits
  the value for single-line results.
- The script first checks the YARA-X and Wasmtime versions, the hashes of the reviewed call path, and an inventory of
  every Rust file that mentions one of the review tokens (`thumbprint`, `pearson_hash`, `Certificate` and similar). It
  also compares the recorded YARA-X archive hash and upstream commit with `vendor/README.md`. If anything changed, the
  job fails and nothing is filtered.
- The raw analysis, an annotated copy and a report are kept as a workflow artifact. No rule or directory is excluded,
  and no alert is dismissed through the API.

Post-processing is needed because inline suppression is
[not implemented for Rust](https://github.com/github/codeql/issues/21637) and `suppressions` is not among GitHub's
[supported SARIF fields][sarif]. Remove this mechanism when the upstream queries recognize these uses.

Run the same source checks and the regression tests locally with `make codeql-review-check`.

## When the check fails

The token inventory also covers first-party files, such as `src/signature.rs` and `src/java_analysis.rs`, whose own
`Certificate` types match the tokens. Editing one of them fails the check even when no finding changed.

1. Read the matching lines in each changed file. Confirm that nothing new consumes a YARA-X certificate, thumbprint or
   TLSH value in a security decision.
2. For a new YARA-X version, compare the reviewed files with the previous version and take the new regions from a
   fresh CodeQL run. Findings that no longer match stay in the upload until they are reviewed.
3. Update the hashes in `.github/codeql-reviewed-findings.json`, and for a new YARA-X version also the archive hash and
   commit under `vendor`. Then update `POLICY_DIGEST` in `scripts/codeql-reviewed-findings.py`, and say in the commit
   message what was reviewed.

The `historical_*` entries in the policy and the SARIF files in `scripts/` record earlier reviews. They are inactive
and serve the regression tests.

[sarif]: https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
[region-default]: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
