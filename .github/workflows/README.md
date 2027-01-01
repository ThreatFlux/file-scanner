# GitHub Workflows Documentation

This directory contains the workflows that build, test, scan and release File
Scanner. Every workflow starts from read-only `contents: read` permissions and
each job requests only the extra scopes it needs. Every third-party action is
pinned to a full commit SHA with its release tag in a trailing comment, and
`validate.yml` fails on any medium or high [zizmor](https://docs.zizmor.sh)
finding.

## Workflows

- `ci.yml` (push and pull request to `main`): formatting, Clippy, tests on Linux
  and macOS (pinned stable and beta), the YARA crypto harness, MSRV, coverage, benchmark
  compilation, the MCP stdio smoke test and a Docker build.
- `security.yml` (push and pull request to `main`, daily): cargo-audit, cargo-deny,
  CodeQL, dependency review, SBOM, TruffleHog and Semgrep.
- `docker.yml` (source changes, `v*` tags, weekly): builds the minimal glibc image,
  smoke-tests it, scans it with Trivy, verifies its embedded SBOMs, and signs it
  before promoting its GHCR aliases.
- `performance.yml` (push and pull request to `main`, weekly): Criterion
  benchmarks; results from `main` are published to GitHub Pages.
- `validate.yml` (workflow changes): yamllint, actionlint and zizmor, plus a Docker
  build when it runs outside a pull request.
- `auto-release.yml` (completed CI or Security Audit of a push to `main`, manual):
  opens a release PR or publishes an approved release after it lands on `main`.
  It does either only if both workflows passed for the commit.
- `crate-chain.yml` (every three hours, manual): opens a pull request that moves
  to new versions of the ThreatFlux crates this repository uses, once they are
  live on crates.io and none of those repositories is part-way through a release.
  It waits at most 72 hours for an unfinished release; a manual run can change that.
  Dependabot handles every other dependency on Fridays.
- `release.yml` (`v*.*.*` tags, manual): builds the release binaries and the SBOM,
  uploads them to the GitHub Release, and handles crates.io.

## Releasing

Release preparation is automatic. Each time CI or Security Audit completes for a
push to `main`, with any result, `auto-release.yml` calls
`ThreatFlux/github_actions`'s reusable auto-release workflow. That workflow
checks that both passed for the commit before it proposes or publishes a
release. It derives the next version from the conventional commits since the
last tag (`fix:` is a patch, `feat:` a minor release; `ci:`, `build:`,
`chore:`, `docs:` and `test:` do not release) and proposes the version bump
in a pull request for code-owner review. After the release PR merges and CI
and Security Audit pass on that `main` commit, the workflow creates the tag and
GitHub Release as the `threatflux-automation` GitHub App
(`TF_AUTOMATION_APP_ID` / `TF_AUTOMATION_APP_PRIVATE_KEY`). Because the App
pushes the tag, the tag push itself starts `release.yml` and `docker.yml`.

The first run that can tag the merged version uses the commit it ran for, also
if `main` has moved on by then. That is normally the merge commit. It can be a
later commit with the same version, for example if its checks finish first or if
a check fails on the merge commit. `git rev-list -n 1 <tag>` shows which commit
was released. If a check fails while a merged version waits for its tag, the run
names the version and fails, or only warns if both checks also started for a
newer commit. If the version is too low for later changes, the run for the
current `main` proposes a higher one.

The release notes list those commits. Only when the tag has no GitHub Release
yet, such as for a manual run, does `release.yml` write them: from the
`CHANGELOG.md` section of that version, or as GitHub's generated list of merged
pull requests when there is no such section.

To rehearse a release without creating anything:

```bash
# What would auto-release do next?
gh workflow run auto-release.yml -f dry_run=true

# Build, package and verify the current main as a release
gh workflow run release.yml --ref main -f version=X.Y.Z -f dry_run=true
```

A `release.yml` dry run builds every target, generates the SBOM, runs the
crates.io package check, and builds and smoke-tests the container image locally
on the runner. It creates no tag, release or asset, publishes no crate, and
pushes no image.

### Release assets

| Platform | Architecture | Asset |
| --- | --- | --- |
| Linux | x86_64 | `file-scanner-vX.Y.Z-linux-amd64.tar.gz` |
| Linux | arm64 | `file-scanner-vX.Y.Z-linux-arm64.tar.gz` |
| macOS | Apple Silicon | `file-scanner-vX.Y.Z-macos-arm64.tar.gz` |
| macOS | Intel | `file-scanner-vX.Y.Z-macos-amd64.tar.gz` |
| Windows | x86_64 | `file-scanner-vX.Y.Z-windows-amd64.zip` |
| SBOM | - | `file-scanner-vX.Y.Z.cdx.json` (CycloneDX 1.5) |
| MCP registry file | - | `server.json`, on releases after 0.4.2 (see below) |

Each archive has a `.sha256` checksum beside it. Asset names follow the
`file-scanner` binary, not the `threatflux-file-scanner` crate name, so download
URLs stay the same across releases. Container images are published
to `ghcr.io/threatflux/file-scanner` by `docker.yml` with semver, `latest` and
commit tags, and are signed with cosign (keyless).

The build initially pushes the full version and commit tags. The serialized
promotion job updates `main`, `latest`, major/minor and Rust-base aliases only
after the exact image digest passes both-platform scans, signing and embedded
SBOM verification. It re-reads accepted main and all stable tags while holding
the promotion lock. `main` and `latest` continue tracking current main; a stale
main build or historical tag retry cannot rewind them. A release tag must match
the package version compiled from Cargo and belong to accepted main history.
Publication-policy regressions run in the existing hosted container review suite.

### Release metadata (`server.json`)

`server.json` in the repository is a template. Its three version strings hold the placeholder `0.0.0`, as do the
two `ARG VERSION` defaults in the `Dockerfile`, so no file needs a hand edit at a release. `release.yml` stamps the
release version in two places:

- `prepare` runs `scripts/stamp_server_json.py` right after it validates the version, writing to the runner temp
  directory. A dry run, and the start of every release, therefore prove the stamp works.
- `upload-assets` writes the stamped file to `artifacts/release-metadata/server.json` after the build artifacts
  are downloaded. The existing upload loop attaches it to the release as the asset `server.json`. Releases up
  to and including 0.4.2 have no such asset. A dry run skips `upload-assets`.

`ci.yml` runs `make release-metadata-check` in the `security-audit` job on every pull request into `main` and
on pushes to `main`. It checks that `server.json` and both Dockerfile defaults hold the placeholder and runs
the unit tests of the stamping script, so a broken template fails CI before a release can be cut.

The release PR changes only `Cargo.toml` and `Cargo.lock`. After tagging,
`docker.yml` promotes `latest` and `main` only while the built commit is still
the head of `main`. Avoid a follow-up release metadata commit that would move
`main` before promotion.

### crates.io

`release.yml` publishes with crates.io trusted publishing: the publish job runs
in the `crates-io` environment and exchanges its OIDC token
(`id-token: write`) for a short-lived token through
`rust-lang/crates-io-auth-action`; no registry secret is stored. Versions that
are already on crates.io are skipped, and a publish failure fails the run.

The crate is published as `threatflux-file-scanner`: crates.io treats `-` and
`_` alike, so the unrelated `file_scanner` crate owns the `file-scanner` name.
The binary stays `file-scanner` and the library stays `file_scanner`. The
package `include` list ships only `src/`, the manifest, `Cargo.lock`, the README,
the changelog and the license. The vendored YARA-X source is never published
from this repository, and the published crate builds against the upstream
YARA-X release (see
[vendor/README.md](../../vendor/README.md#distribution-scope)).

Publishing from the workflow is disabled with the repository variable
`CRATES_IO_PUBLISH=false` until the first version is on crates.io: trusted
publishing cannot create a new crate. While it is disabled, real releases skip
crates.io; dry runs still run `cargo publish --dry-run` on the package.

#### First publish (one time)

A maintainer publishes the first version by hand from a release tag, with a
short-lived API token:

1. On crates.io, create an API token under Account Settings > API Tokens with
   the `publish-new` scope, restricted to the `threatflux-file-scanner` crate
   name, with the shortest expiry available.
2. Publish from a clean checkout of the release tag:

   ```bash
   git clone --depth 1 --branch vX.Y.Z https://github.com/ThreatFlux/file-scanner /tmp/threatflux-file-scanner-publish
   cd /tmp/threatflux-file-scanner-publish
   cargo login            # paste the token when prompted
   cargo publish --locked -p threatflux-file-scanner
   cargo logout
   ```

3. Revoke the token on crates.io.

Then switch the repository to trusted publishing:

1. On the crate's crates.io Settings > Trusted Publishing page, add a GitHub
   publisher: owner `ThreatFlux`, repository `file-scanner`, workflow
   `release.yml`, environment `crates-io`.
2. Delete the `CRATES_IO_PUBLISH` repository variable
   (`gh variable delete CRATES_IO_PUBLISH -R ThreatFlux/file-scanner`), so the
   next release publishes through `release.yml`.
3. On the same crates.io settings page, turn on "Require trusted publishing"
   so API tokens can no longer publish the crate.

## Container image

The `Dockerfile` builds on the pinned official `rust:1.101.0-trixie` image.
Requested Rust components are installed as root and the exact compiler version
is asserted before the nonroot build. The pinned minimal Wolfi
glibc runtime runs as uid 65532 under `tini`, with no shell or package manager.
Pass scanner arguments straight to the container:

```bash
docker run --rm -v /path/to/files:/data:ro ghcr.io/threatflux/file-scanner /data/file.bin --format json
```

## Maintenance

At 06:00 UTC on Fridays, Dependabot checks Cargo, GitHub Actions and the
Dockerfile for routine version updates in one `nightly-dependencies` pull
request. `crate-chain.yml` moves the ThreatFlux crates instead. Dependabot
security updates follow the repository's security settings. When updating an action by
hand, pin the commit SHA that its release tag resolves to and keep the tag in
the trailing comment. Refresh the Wolfi runtime digest with:

```bash
docker buildx imagetools inspect cgr.dev/chainguard/glibc-dynamic:latest | awk '/^Digest:/{print $2; exit}'
```
