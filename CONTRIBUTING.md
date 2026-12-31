# Contributing to File Scanner

Thank you for your interest in contributing to File Scanner! We welcome contributions from the community
and are grateful for any help you can provide.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [How to Contribute](#how-to-contribute)
- [Development Setup](#development-setup)
- [Coding Standards](#coding-standards)
- [Testing](#testing)
- [Pull Request Process](#pull-request-process)
- [Issue Guidelines](#issue-guidelines)
- [Security Vulnerabilities](#security-vulnerabilities)
- [Community](#community)

## Code of Conduct

We are committed to providing a welcoming and inclusive environment. Please read and follow our Code of Conduct:

- Be respectful and inclusive
- Welcome newcomers and help them get started
- Focus on constructive criticism
- Respect differing viewpoints and experiences
- Show empathy towards other community members

## Getting Started

1. **Fork the Repository**

   ```bash
   # Fork via GitHub UI, then:
   git clone https://github.com/YOUR_USERNAME/file-scanner.git
   cd file-scanner
   git remote add upstream https://github.com/ThreatFlux/file-scanner.git
   ```

2. **Set Up Development Environment**

   ```bash
   # Install Rust
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

   # On x86_64 Linux the repository links with clang and lld
   sudo apt-get install -y build-essential clang lld
   ```

3. **Build and Test**

   ```bash
   cargo build
   cargo test
   cargo clippy
   ```

   rustup installs the pinned toolchain with rustfmt and clippy from `rust-toolchain.toml`.

## How to Contribute

### Ways to Contribute

- **Report Bugs**: Open an issue describing the bug
- **Suggest Features**: Open an issue with your idea
- **Improve Documentation**: Fix typos, clarify instructions
- **Submit Code**: Fix bugs or implement features
- **Add Tests**: Improve test coverage
- **Code Review**: Review pull requests

### Good First Issues

Look for issues labeled:

- `good first issue` - Great for newcomers
- `help wanted` - We need help with these
- `documentation` - Documentation improvements

## Development Setup

### Prerequisites

```bash
# Required
rustc 1.97.1+
cargo 1.97.1+

# Recommended
git 2.0+
make (optional)
```

### Building

```bash
# Debug build
cargo build

# Release build
cargo build --release

# Watch mode (auto-rebuild; needs cargo-watch)
cargo watch -x build
```

### Running

```bash
# Scan a file with the debug build
cargo run -- /path/to/file

# Start the MCP server on stdin and stdout
cargo run -- mcp-stdio
```

The scanner has no log-level setting: `RUST_LOG` has no effect.

## Coding Standards

### Rust Style Guide

We follow the official [Rust Style Guide](https://doc.rust-lang.org/style-guide/):

```rust
// Good: Use descriptive names
pub fn calculate_file_hash(path: &Path) -> Result<String> {
    // Implementation
}

// Bad: Unclear names
pub fn calc_h(p: &Path) -> Result<String> {
    // Implementation
}
```

### Repository Hooks and Local Checks

Development uses the pinned Rust 1.101.0 toolchain; the supported consumer MSRV
remains 1.97.1. Install the repository hooks before committing:

```bash
make hooks-install
make ci-local
```

The hooks resolve the current worktree and check formatting, staged whitespace,
and conventional commit subjects. Existing custom hooks are preserved. The full
local gate checks the workspace: formatting, strict linting, build, unit and
integration tests, doctests, strict documentation,
benchmark compilation, MSRV, audit, dependency policy, and every workflow file.
Tests and timeouts propagate failure; no integration failures are suppressed.

Install actionlint 1.7.12 and yamllint 1.38.0 before the workflow gate. Tool paths
can be supplied through `ACTIONLINT_BIN` and `YAMLLINT_BIN`. The hook installer and the workflow gate also need
`ripgrep`, and actionlint uses `shellcheck` for embedded scripts. Cargo audit 0.23.0
and cargo-deny 0.22.3 are the pinned security tools used by CI.

The optional `.pre-commit-config.yaml` adds file validation and extra Rust checks
with the pre-commit framework. Install it with `uv tool install pre-commit`, then
run `pre-commit run --all-files`. Its local Rust hooks use the existing toolchain.

#### Manual Code Quality Checks

If you prefer manual checks:

```bash
# Format code
cargo fmt

# Check formatting
cargo fmt -- --check

# Lint everything, as CI does
make lint

# Security audit
cargo audit
```

### Documentation

- Add doc comments to all public APIs
- Include examples in doc comments
- Keep comments up-to-date with code

```rust
/// Calculates the SHA-256 hash of a file, as lowercase hex.
///
/// # Errors
///
/// Returns an error if the file cannot be read.
pub async fn calculate_sha256_only(path: &Path) -> Result<String> {
    // Implementation
}
```

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
feat: add support for BLAKE3 hashing
fix: correct string extraction for UTF-16
docs: update installation guide for Windows
test: add tests for binary parser
refactor: simplify hash calculation logic
perf: optimize string extraction for large files
chore: update dependencies
```

## Testing

### Running Tests

```bash
# Run all tests
cargo test

# Run specific test
cargo test test_name

# Run with output
cargo test -- --nocapture

# Run the two timing-sensitive hash tests, which are ignored by default
cargo test --locked --test hash_test -- --ignored

# Run benchmarks
cargo bench
```

### Writing Tests

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_a_known_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.txt");
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            calculate_sha256_only(&path).await.unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn a_missing_file_is_an_error() {
        assert!(calculate_sha256_only(Path::new("nonexistent.txt")).await.is_err());
    }
}
```

Integration tests go in `tests/`. The sample binaries they use are in `test_programs/`.

### Test Coverage

```bash
# Install cargo-llvm-cov (this target also installs sccache)
make setup-optimization

# Generate the report in target/llvm-cov/html/
make coverage-html
```

## Pull Request Process

1. **Create a Feature Branch**

   ```bash
   git checkout -b feature/your-feature-name
   ```

2. **Make Your Changes**
   - Write code following our standards
   - Add tests for new functionality
   - Update documentation

3. **Test Your Changes**

   ```bash
   make ci-local
   ```

4. **Commit Your Changes**

   ```bash
   git add .
   git commit -m "feat: add awesome feature"
   ```

5. **Push to Your Fork**

   ```bash
   git push origin feature/your-feature-name
   ```

6. **Open a Pull Request**
   - Go to GitHub and click "New Pull Request"
   - Select your branch
   - Fill out the PR template
   - Link related issues

### PR Requirements

- [ ] Code follows style guidelines
- [ ] Tests pass locally
- [ ] New features have tests
- [ ] Documentation is updated
- [ ] Commit messages follow conventions
- [ ] PR description explains changes

### Review Process

1. Automated checks run (tests, linting)
2. Code review by maintainers
3. Address feedback
4. Approval and merge

## Issue Guidelines

### Bug Reports

Please include:

- File Scanner version
- Operating system
- Steps to reproduce
- Expected behavior
- Actual behavior
- Error messages/logs

The [bug report form](.github/ISSUE_TEMPLATE/bug_report.md) asks for these.

### Feature Requests

Please include:

- Use case description
- Proposed solution
- Alternative solutions
- Additional context

The [feature request form](.github/ISSUE_TEMPLATE/feature_request.md) asks for these.

## Security Vulnerabilities

**DO NOT** open public issues for security vulnerabilities.

Instead:

1. Open a private [security advisory](https://github.com/ThreatFlux/file-scanner/security/advisories/new), or email
   <security@threatflux.com>
2. Include:
   - Description of vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

See [SECURITY.md](SECURITY.md) for details.

## Community

### Communication Channels

- **GitHub Issues**: Bug reports, feature requests
- **GitHub Discussions**: General questions, ideas
- **Email**: <contact@threatflux.com>

### Getting Help

- Check existing issues/discussions
- Read the documentation
- Ask in GitHub Discussions

## Development Tips

### Useful Commands

```bash
# Watch tests
cargo watch -x test

# Check before committing
make ci-local

# Generate docs
cargo doc --open

# Update dependencies
cargo update

# Audit dependencies
cargo audit
```

### Performance Testing

```bash
# Profile with flamegraph (needs cargo-flamegraph)
cargo flamegraph -- /path/to/large/file

# Run the hash or the parser benchmarks
cargo bench --bench hash_benchmark
cargo bench --bench parser_benchmark

# Memory profiling
valgrind --tool=massif target/release/file-scanner /path/to/file
```

### Debugging

```bash
# Debug with lldb
rust-lldb target/debug/file-scanner /path/to/file

# Debug with gdb
rust-gdb target/debug/file-scanner /path/to/file
```

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for contributing to File Scanner!
