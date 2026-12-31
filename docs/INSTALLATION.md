# Installation Guide

This guide covers installing File Scanner on various platforms.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Prebuilt Binaries](#prebuilt-binaries)
- [Building from Source](#building-from-source)
- [Installing from crates.io](#installing-from-cratesio)
- [Docker Installation](#docker-installation)
- [Platform-Specific Instructions](#platform-specific-instructions)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows](#windows)
- [Optional Dependencies](#optional-dependencies)
- [Verifying Installation](#verifying-installation)
- [Troubleshooting](#troubleshooting)

## Prerequisites

### Required

- **Rust**: Version 1.97.1 or later (development toolchain: 1.101.0)

  ```bash
  # Install Rust via rustup
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

  # Verify installation
  rustc --version
  cargo --version
  ```

### Recommended

- **Git**: For cloning the repository
- **Make**: For using the Makefile (optional)

### Also needed to build

- **C compiler**: Some dependencies compile C code (pkg-config and OpenSSL are not needed)
- **clang and lld**, on x86_64 Linux only: `.cargo/config.toml` in this repository selects them as the linker

## Prebuilt Binaries

[GitHub Releases](https://github.com/ThreatFlux/file-scanner/releases) carry archives for Linux and macOS (x86_64 and
arm64) and Windows (x86_64), each with a `.sha256` file beside it. Unpack the archive and put `file-scanner` on your
`PATH`.

## Building from Source

### Standard Build

```bash
# Clone the repository
git clone https://github.com/ThreatFlux/file-scanner.git
cd file-scanner

# Build in release mode (optimized)
cargo build --release

# The binary will be at: ./target/release/file-scanner
```

### Development Build

```bash
# Build with debug symbols
cargo build

# Run tests
cargo test

# Run on a file
cargo run -- /path/to/file
```

### Using Make

```bash
# Build release version (make build is the debug build)
make release

# Run the fast unit tests
make test

# Install to ~/.cargo/bin
make install

# Clean build artifacts
make clean
```

## Installing from crates.io

This works once [crates.io](https://crates.io/crates/threatflux-file-scanner) lists a release. Until then use a prebuilt
binary or build from source. The crate is named `threatflux-file-scanner`, because the `file-scanner` name belongs to an
unrelated crate, and installs the `file-scanner` binary:

```bash
cargo install threatflux-file-scanner --locked
```

That build uses the upstream YARA-X release. Release binaries and container images carry the vendored YARA-X patch
described in [vendor/README.md](../vendor/README.md#distribution-scope).

## Docker Installation

### Using Pre-built Image

```bash
docker pull ghcr.io/threatflux/file-scanner:latest

# Scan a file from a read-only mount
docker run --rm -v /path/to/files:/data:ro ghcr.io/threatflux/file-scanner:latest /data/file.bin --format json
```

To run the MCP server from the image (which needs the files mounted at a path the client knows), see
[MCP.md](MCP.md#docker).

### Building Docker Image

```bash
# Build the image
docker build -t file-scanner .

# The runtime image has no shell; pass scanner arguments directly
docker run --rm -v /path/to/files:/data:ro file-scanner /data/file.bin --all --format json
```

### Docker Compose

```yaml
services:
  file-scanner:
    build: .
    volumes:
      - ./samples:/data:ro
    command: ["/data/sample.exe", "--format", "json"]
```

## Platform-Specific Instructions

### Linux

#### Ubuntu/Debian

```bash
# Install build dependencies
sudo apt-get update
sudo apt-get install -y build-essential clang lld

# Optional: Install signature verification tools
sudo apt-get install -y osslsigncode gpg

# Build File Scanner
cargo build --release
```

#### Fedora/RHEL/CentOS

```bash
# Install build dependencies
sudo dnf install -y gcc clang lld

# Optional: Install signature verification tools
sudo dnf install -y osslsigncode gnupg2

# Build File Scanner
cargo build --release
```

#### Arch Linux

```bash
# Install build dependencies
sudo pacman -S base-devel clang lld

# Build File Scanner
cargo build --release
```

### macOS

```bash
# Install Xcode Command Line Tools
xcode-select --install

# Optional: Install signature verification tools (needs Homebrew)
brew install osslsigncode gnupg

# Build File Scanner
cargo build --release

# Note: On Apple Silicon Macs
# Ensure you're using native ARM64 Rust toolchain
rustup default stable-aarch64-apple-darwin
```

### Windows

#### Using PowerShell

```powershell
# Install Rust (if not installed)
# Download and run: https://win.rustup.rs/

# Install Visual Studio Build Tools
# Download from: https://visualstudio.microsoft.com/downloads/

# Clone and build
git clone https://github.com/ThreatFlux/file-scanner.git
cd file-scanner
cargo build --release

# Binary location: .\target\release\file-scanner.exe
```

#### Using WSL2

```bash
# Inside WSL2, follow Linux instructions
sudo apt-get update
sudo apt-get install -y build-essential clang lld
cargo build --release
```

## Optional Dependencies

### Signature Verification Tools

- **osslsigncode**: For Authenticode signature verification

  ```bash
  # Linux
  sudo apt-get install osslsigncode

  # macOS
  brew install osslsigncode
  ```

- **GPG**: For GPG signature verification

  ```bash
  # Linux
  sudo apt-get install gpg

  # macOS
  brew install gnupg
  ```

- **codesign**: For macOS signature verification (macOS only)
  - Included with Xcode Command Line Tools

### Test Program Compilers

The sample binaries in `test_programs/` are prebuilt. To rebuild them, see
[test_programs/README.md](../test_programs/README.md).

## Verifying Installation

### Basic Test

```bash
# Check version
./target/release/file-scanner --version

# Run help
./target/release/file-scanner --help

# Test on a system file
./target/release/file-scanner /bin/ls
```

### MCP Server Test

The server expects one JSON object per line on stdin and starts with `initialize`:

```bash
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",'
INIT+='"capabilities":{},"clientInfo":{"name":"test","version":"1"}}}'
printf '%s\n' "$INIT" \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | ./target/release/file-scanner mcp-stdio 2>/dev/null | jq -c '{id, tools: (.result.tools // [] | length)}'
```

The second line of output should report 19 tools. To connect a client, see [MCP.md](MCP.md#client-setup); the binary
is at `target/release/file-scanner` after a source build and at `~/.cargo/bin/file-scanner` after `cargo install`. Use
the absolute path in client configuration.

## Troubleshooting

### Common Issues

#### Rust Version Too Old

```bash
# Update Rust
rustup update stable
rustup default stable
```

#### A native dependency fails to compile

Install a C compiler (`build-essential` on Debian and Ubuntu, `gcc` on Fedora, Xcode command line tools on macOS).
OpenSSL and pkg-config are not needed.

#### "linker `clang` not found" or "invalid linker name in argument '-fuse-ld=lld'"

On x86_64 Linux this repository links with clang and lld. Install both packages (`clang` and `lld`).

#### Permission Denied

```bash
# Make binary executable
chmod +x ./target/release/file-scanner

# Or install to PATH
sudo cp ./target/release/file-scanner /usr/local/bin/
```

#### Out of Memory During Build

```bash
# Limit parallel jobs
cargo build --release -j 2

# Or increase swap space
sudo fallocate -l 4G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
```

### Getting Help

- Check [GitHub Issues](https://github.com/ThreatFlux/file-scanner/issues)
- Ask in [GitHub Discussions](https://github.com/ThreatFlux/file-scanner/discussions)

## Next Steps

- Read the [Usage Guide](USAGE.md) to learn how to use File Scanner
- Read the [MCP guide](MCP.md) to use the scanner from Claude Code, Claude Desktop, Cursor or VS Code
- See [Architecture](ARCHITECTURE.md) to understand the codebase
