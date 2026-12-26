#!/usr/bin/env python3
"""Build, check and register a local File Scanner stdio server with Codex."""
import argparse
import asyncio
import bz2
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import platform
import re
import runpy
import shutil
import stat
import sys
import tarfile
import unicodedata
import tempfile
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SMOKE = runpy.run_path(str(ROOT / "scripts/mcp-smoke.py"))
EXE = "file-scanner.exe" if os.name == "nt" else "file-scanner"
MAX_BYTES = 512 << 20
HOST_TARGET = r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_.]+)+"
SERVER_NAME = r"[A-Za-z0-9_][A-Za-z0-9_-]*"
ISOLATION_ENV = "FILE_SCANNER_ISOLATION"
ISOLATION_GUIDE = (
    "The installer cannot manage isolation settings. Use manual registration with "
    "mcp-stdio --isolation bwrap --allow-root /absolute/directory. See docs/MCP.md."
)
DEFAULT_DIR = Path.home() / ".local/share/threatflux/file-scanner"


def digest(stream, output=None):
    h = hashlib.sha256()
    total = 0
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        total += len(chunk)
        if total > MAX_BYTES:
            raise ValueError("File exceeds the 512 MiB verification limit")
        h.update(chunk)
        if output is not None:
            output.write(chunk)
    return h.hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return digest(stream)


def check_member(name):
    if (not name or name.startswith("/") or "\\" in name or ":" in name
            or ".." in PurePosixPath(name).parts or str(PurePosixPath(name)) != name):
        raise ValueError("Select one relative regular file in the archive")


def member_hash(path, member):
    """Stream exactly one regular member. Archive paths are never written to disk."""
    check_member(member)
    if zipfile.is_zipfile(path):
        return zip_member_hash(path, member)
    return tar_member_hash(path, member)


def zip_member_hash(path, member):
    with zipfile.ZipFile(path) as archive:
        found = [item for item in archive.infolist() if item.filename == member]
        if len(found) != 1:
            raise ValueError("Expected exactly one matching ZIP member")
        item = found[0]
        if (item.is_dir() or item.file_size > MAX_BYTES
                or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
            raise ValueError("Invalid ZIP member type or size")
        with archive.open(item) as stream:
            return digest(stream)


def tar_source(path):
    """Open the decompressor separately so tarfile cannot bypass the byte limit."""
    with path.open("rb") as source:
        magic = source.read(6)
    if magic.startswith(b"\x1f\x8b"):
        return gzip.open(path, "rb")
    if magic.startswith(b"BZh"):
        return bz2.open(path, "rb")
    if magic == b"\xfd7zXZ\0":
        return lzma.open(path, "rb")
    if magic.startswith(b"\x28\xb5\x2f\xfd") and sys.version_info >= (3, 14):
        from compression import zstd
        return zstd.open(path, "rb")
    return path.open("rb")


def tar_member_hash(path, member):
    # PAX and GNU extension records are consumed before tarfile yields a member.
    # Stage only a bounded anonymous stream. Never use names from the archive.
    with tar_source(path) as source, tempfile.TemporaryFile() as expanded:
        remaining = MAX_BYTES
        while chunk := source.read(min(1 << 20, remaining + 1)):
            if len(chunk) > remaining:
                raise ValueError("Expanded TAR exceeds the verification limit")
            expanded.write(chunk)
            remaining -= len(chunk)
        expanded.seek(0)
        return checked_tar_hash(expanded, member)


def checked_tar_hash(expanded, member):
    result = None
    with tarfile.open(fileobj=expanded, mode="r|") as archive:
        for i, item in enumerate(archive):
            if i >= 100000 or item.offset_data + item.size > MAX_BYTES:
                raise ValueError("TAR contents exceed verification limits")
            if item.name != member:
                continue
            if result or not item.isreg() or item.issparse():
                raise ValueError("Expected a unique regular TAR member")
            with archive.extractfile(item) as stream:
                result = digest(stream)
    if not result:
        raise ValueError("Missing TAR member")
    return result


def github(url):
    request = Request(url, headers={"User-Agent": "ThreatFlux-file-scanner-installer",
                                    "Accept": "application/vnd.github+json"})
    response = urlopen(request, timeout=45)  # nosec B310 - fixed GitHub HTTPS endpoints
    target = urlsplit(response.url)
    if (target.scheme != "https" or target.hostname not in
            {"api.github.com", "github.com", "release-assets.githubusercontent.com",
             "objects.githubusercontent.com", "github-releases.githubusercontent.com"}):
        response.close()
        raise ValueError("Unexpected asset origin")
    return response


def validate_release(repository, tag, asset, member):
    """Match the UTF-8 byte and Unicode control limits enforced by Rust."""
    for value in [repository, tag, asset, member]:
        if not value or len(value.encode("utf-8")) > 256 or any(unicodedata.category(c) == "Cc" for c in value):
            raise ValueError("Invalid catalog field")
    if (not re.fullmatch(r"[\w.-]+/[\w.-]+", repository, flags=re.ASCII)
            or "/" in asset or any(s in (".", "..") for s in [*repository.split("/"), tag, asset])):
        raise ValueError("Use OWNER/REPO, an exact tag and an exact asset name")
    if member != "-":
        check_member(member)


def release_asset(repository, tag, asset):
    suffix = quote(tag, safe="")
    with github(f"https://api.github.com/repos/{repository}/releases/tags/{suffix}") as response:
        raw = response.read((4 << 20) + 1)
        if len(raw) > 4 << 20:
            raise ValueError("Release metadata exceeds 4 MiB")
        metadata = json.loads(raw)
    assets = [a for a in metadata["assets"] if a["name"] == asset]
    if metadata["tag_name"] != tag or len(assets) != 1:
        raise ValueError("Expected a single asset at the requested tag")
    advertised = assets[0].get("digest") or ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", advertised) or assets[0]["size"] > MAX_BYTES:
        raise ValueError("GitHub must publish a SHA-256 for an asset up to 512 MiB")
    return advertised.split(":")[1], assets[0]["size"]


def release_entry(repository, tag, asset, member):
    """Only user-selected public GitHub releases. Never look up data from a sample."""
    validate_release(repository, tag, asset, member)
    reference, size = release_asset(repository, tag, asset)
    suffix = quote(tag, safe="")
    entry = dict(repository=repository, tag=tag, asset=asset, asset_sha256=reference, sha256=reference)
    if member == "-":
        return entry
    url = f"https://github.com/{repository}/releases/download/{suffix}/{quote(asset, safe='')}"
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "asset"
        with github(url) as response, path.open("xb") as out:
            actual = digest(response, out)
        if actual != reference or path.stat().st_size != size:
            raise ValueError("Downloaded asset differs from GitHub's published digest or size")
        entry.update(member=member, sha256=member_hash(path, member))
    return entry


def scopes(roots, files):
    if not roots and not files:
        raise ValueError("Choose --allow-root or --allow-file for this registration")
    args = ["--require-canonical-scope"]
    for flag, paths in (("--allow-root", roots), ("--allow-file", files)):
        for path in paths:
            canonical = path.expanduser().resolve(strict=True)
            if not (canonical.is_file() if flag == "--allow-file" else canonical.is_dir()):
                raise ValueError(f"Invalid {flag} path {canonical}")
            args.extend([flag, str(canonical)])
    return args


def verify(binary, args):
    """Check the exact startup arguments, then exercise a separate file-only grant."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        sample = base / "sample.txt"
        sample.write_text("MCP smoke test " + SMOKE["SAMPLE_URL"], encoding="utf-8")
        messages = SMOKE["requests_for"](sample)
        # A grant-free --verify-only run uses this disposable sample for both checks.
        sample_args = scopes([], [sample])
        probe = [*sample_args, *args] if not args or args[0] == "--release-catalog" else args
        SMOKE["run_session"](binary, base, base / "cache", messages[:3], server_args=probe)
        expected = file_hash(sample)
        messages[3]["params"]["arguments"].update(profile="triage", expected_sha256=expected)
        denied = base / "sibling.txt"
        denied.write_text("denied", encoding="utf-8")
        messages.append(dict(jsonrpc="2.0", id=6, method="tools/call", params=dict(
            name="analyze_file", arguments=dict(file_path=str(denied)))))
        responses = SMOKE["run_session"](binary, base, base / "cache", messages,
                                         server_args=sample_args)
        SMOKE["validate_responses"](responses, sample)
        result = SMOKE["tool_text"](responses[3]["result"], "analyze_file")
        if result["sha256"] != expected or result["trust"]["expected_sha256_match"] is not True:
            raise RuntimeError("Scanner did not confirm the independent digest")
        if not responses[6]["result"].get("isError"):
            raise RuntimeError("Single-file boundary failed")


def codex_home():
    """Codex runs in ROOT even if the installer was launched from elsewhere."""
    path = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    return path if path.is_absolute() else ROOT / path


def tool_options(name, capture):
    # Pin resolution to the absolute location chosen by the operator's PATH.
    # Preserve the executable name so rustup's toolchain proxies work.
    exe = shutil.which(name)
    if not exe or not Path(exe).is_absolute():
        raise ValueError(f"Missing absolute path to {name}")
    options = {"executable": exe, "cwd": ROOT, "stdout": asyncio.subprocess.PIPE if capture else None}
    if name == "codex":
        options["env"] = dict(os.environ, CODEX_HOME=str(codex_home()))
    return options


async def start_tool(program, args, capture):
    """Only allow the build and registration operations the installer needs. No shell or command strings."""
    if program == "rustc" and args == ("-vV",):
        return await asyncio.create_subprocess_exec("rustc", "-vV", **tool_options("rustc", capture))
    if program == "cargo" and args == ("metadata", "--format-version=1", "--locked", "--no-deps"):
        return await asyncio.create_subprocess_exec(
            "cargo", "metadata", "--format-version=1", "--locked", "--no-deps", **tool_options("cargo", capture))
    if program == "cargo" and len(args) == 7 and args[:4] == ("build", "--locked", "--release", "--target"):
        if args[5:] == ("--bin", "file-scanner") and re.fullmatch(HOST_TARGET, args[4]):
            return await asyncio.create_subprocess_exec(
                "cargo", "build", "--locked", "--release", "--target", args[4], "--bin", "file-scanner",
                **tool_options("cargo", capture))
    if program == "codex":
        return await codex_tool(args, capture)
    raise ValueError("Unsupported installer operation")


async def codex_tool(args, capture):
    if args == ("mcp", "list", "--json"):
        return await asyncio.create_subprocess_exec(
            "codex", "mcp", "list", "--json", **tool_options("codex", capture))
    if len(args) == 4 and args[:2] == ("mcp", "get") and args[3] == "--json" and re.fullmatch(SERVER_NAME, args[2]):
        return await asyncio.create_subprocess_exec(
            "codex", "mcp", "get", args[2], "--json", **tool_options("codex", capture))
    if args[:2] == ("mcp", "add"):
        return await add_server(args[2:], capture)
    raise ValueError("Unsupported installer operation")


async def add_server(args, capture):
    name, separator, binary, transport, *scope = args
    if separator != "--" or transport != "mcp-stdio" or not re.fullmatch(SERVER_NAME, name):
        raise ValueError("Invalid server registration")
    if not Path(binary).is_absolute() or Path(binary).name != EXE or not Path(binary).is_file():
        raise ValueError("Expected an installed scanner binary")
    SMOKE["validate_scope_args"](scope)
    return await asyncio.create_subprocess_exec(
        "codex", "mcp", "add", name, "--", binary, "mcp-stdio", *scope, **tool_options("codex", capture))


async def run_tool(program, args, *, capture, timeout):
    child = await start_tool(program, args, capture)
    try:
        output, _ = await asyncio.wait_for(child.communicate(), timeout)
    except asyncio.TimeoutError as error:
        if child.returncode is None:
            child.kill()
        await child.wait()
        raise RuntimeError(f"{program} timed out") from error
    if child.returncode:
        raise RuntimeError(f"{program} exited with status {child.returncode}")
    return output.decode() if output else ""


def invoke(program, *args, capture=True, timeout=30):
    return asyncio.run(run_tool(program, args, capture=capture, timeout=timeout))


def configured(name):
    entries = json.loads(invoke("codex", "mcp", "list", "--json"))
    return next((entry for entry in entries if entry["name"] == name), None)


def replacement_settings_clear(entry):
    # Codex list omits tool filters. An empty enabled_tools list also disables
    # all tools, so only an explicit null confirms the default.
    transport = entry.get("transport", {})
    defaults = ("enabled_tools", "disabled_tools", "startup_timeout_sec", "tool_timeout_sec")
    return (all(key in entry and entry[key] is None for key in defaults)
            and transport.get("cwd") is None and not transport.get("env") and not transport.get("env_vars"))


def manages_isolation(entry):
    """Check names as Codex can mask environment values in its listing."""
    transport = entry.get("transport") or {}
    names = [*(transport.get("env") or {}), *(transport.get("env_vars") or [])]
    if any(name.upper() == ISOLATION_ENV for name in names):
        return True
    if Path(transport.get("command") or "").name in {"bwrap", "bubblewrap"}:
        return True
    for arg in transport.get("args") or []:
        key = arg.partition("=")[0]
        if key == "--isolation" or key.upper() == ISOLATION_ENV:
            return True
    return False


def direct_registration(transport, binary):
    """Only upgrade a direct scanner command. Never try to interpret wrapper code."""
    args = transport.get("args") or []
    command = Path(transport.get("command") or "")
    if not command.is_absolute() or args[:1] != ["mcp-stdio"]:
        return False
    if command == binary:
        return True
    # An earlier build published in this install directory can have another digest.
    if (command.name != EXE or command.parent.parent != binary.parent.parent
            or not re.fullmatch(r"[0-9a-f]{64}", command.parent.name)
            or command.is_symlink() or command.parent.is_symlink() or not command.is_file()):
        return False
    return file_hash(command) == command.parent.name


def saved_entry(name):
    """The CLI can omit settings such as required from both JSON views."""
    try:
        if sys.version_info >= (3, 11):
            import tomllib
        else:
            import tomli as tomllib
    except ImportError as error:
        raise RuntimeError("Checking replacement settings requires Python 3.11+ or tomli.") from error
    try:
        with (codex_home() / "config.toml").open("rb") as config:
            return tomllib.load(config).get("mcp_servers", {}).get(name)
    except FileNotFoundError:
        return None
    except (AttributeError, TypeError, OSError, ValueError) as error:
        raise RuntimeError("Cannot confirm saved settings. Inspect the named Codex entry.") from error


def check_saved_settings(name, transport):
    # Compare all saved keys. This also protects future options unknown to this installer.
    saved = saved_entry(name)
    expected = {"command": transport["command"], "args": transport["args"]}
    if saved != expected and saved != dict(expected, enabled=True):
        raise RuntimeError(f"Cannot verify default settings for {name}. "
                           "Inspect the entry and use manual registration or another --name.")


def check_replacement(name, old, binary):
    """Inspect the detailed entry before mcp add can discard its settings."""
    transport = old.get("transport") or {}
    if transport.get("type") != "stdio" or not direct_registration(transport, binary):
        raise ValueError(f"Cannot establish isolation for {name}. Use manual registration or another --name.")
    # Permit a plain legacy registration or the grant and catalog options
    # that this installer knows how to set. Preserve any other controls.
    previous_args = transport["args"][1:]
    if previous_args:
        try:
            SMOKE["validate_scope_args"](previous_args)
        except ValueError as error:
            raise ValueError(f"Preserving custom options for {name}. "
                             "Use manual registration or another --name.") from error
    detail = json.loads(invoke("codex", "mcp", "get", name, "--json"))
    if (detail.get("name") != name or detail.get("enabled") is not True
            or detail.get("transport") != transport or not replacement_settings_clear(detail)):
        raise RuntimeError(f"Refusing replacement of {name}. Settings are customized or changed during inspection. "
                           "Use manual registration or another --name.")
    check_saved_settings(name, transport)


def registration_matches(name, entry, command):
    if not entry or entry.get("name") != name or not entry.get("enabled"):
        return False
    transport = entry.get("transport") or {}
    return (transport.get("type") == "stdio" and transport.get("command") == command[0]
            and transport.get("args") == command[1:])


def verify_registration(name, command, replace):
    current = json.loads(invoke("codex", "mcp", "get", name, "--json")) if replace else configured(name)
    if not registration_matches(name, current, command):
        raise RuntimeError("Codex did not report the expected stdio registration. Inspect the entry before use.")
    if replace and not replacement_settings_clear(current):
        raise RuntimeError("Cannot verify replacement settings. Inspect the named Codex entry before using it.")
    if replace:
        check_saved_settings(name, current["transport"])


def register(name, binary, args, replace):
    command = [str(binary), "mcp-stdio", *args]
    old = configured(name)
    if old and manages_isolation(old):
        raise ValueError(f"Preserving isolation for {name}. {ISOLATION_GUIDE}")
    if not replace and registration_matches(name, old, command):
        return
    if old and not replace:
        raise ValueError(f"{name} is already configured. Use another --name or pass --replace to change it.")
    if old:
        check_replacement(name, old, binary)
    elif replace and saved_entry(name) is not None:
        raise RuntimeError("Saved settings disagree with the Codex server list. Use manual registration.")
    invoke("codex", "mcp", "add", name, "--", *command, capture=False)
    verify_registration(name, command, replace)


def install_file(source, root, executable=False):
    """Publish by digest without overwriting a different installed server or catalog."""
    sha = file_hash(source)
    dest = root / sha / (EXE if executable else "releases.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            stage = Path(tmp) / dest.name
            shutil.copyfile(source, stage)
            stage.chmod(0o700 if executable else 0o600)
            if file_hash(stage) != sha:
                raise ValueError("Source changed during installation")
            os.link(stage, dest)
    if dest.is_symlink() or file_hash(dest) != sha:
        raise ValueError(f"Unexpected contents at {dest}")
    return dest


def parse_options():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Registration requires --allow-root or --allow-file. Grants override FILE_SCANNER_ALLOWED_ROOTS.",
    )
    parser.add_argument("--name", default="file-scanner")
    parser.add_argument("--binary", type=Path, help="Trusted local build. Default builds the native release.")
    parser.add_argument("--allow-root", type=Path, action="append", default=[])
    parser.add_argument("--allow-file", type=Path, action="append", default=[])
    parser.add_argument("--install-dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--replace", action="store_true", help="Update a direct scanner entry with default settings")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--release-catalog", type=Path, help="Reuse an existing offline JSON catalog")
    source.add_argument("--github-release", nargs=4, action="append", default=[],
                        metavar=("OWNER/REPO", "TAG", "ASSET", "MEMBER"),
                        help="Add a release to the offline catalog. Use - for a raw asset.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--catalog-only", type=Path, help="Write a new catalog and exit")
    mode.add_argument("--verify-only", action="store_true", help="Skip installation and Codex registration")
    options = parser.parse_args()
    if not re.fullmatch(SERVER_NAME, options.name):
        parser.error("Invalid server name")
    if options.catalog_only and not options.github_release:
        parser.error("--catalog-only requires --github-release")
    if not options.catalog_only and os.environ.get(ISOLATION_ENV, "none") != "none":
        parser.error(ISOLATION_GUIDE)
    if not (options.verify_only or options.catalog_only or options.allow_root or options.allow_file):
        parser.error("Registration requires --allow-root or --allow-file. Grants override FILE_SCANNER_ALLOWED_ROOTS.")
    if not (options.verify_only or options.catalog_only) and not shutil.which("codex"):
        parser.error("Codex CLI is required for registration. Use --verify-only to check the server alone.")
    return options


def prepare_catalog(options):
    entries = [release_entry(*spec) for spec in options.github_release]
    if len({entry["sha256"] for entry in entries}) != len(entries):
        raise ValueError("Duplicate file digest in release catalog")
    payload = json.dumps(entries, indent=2) + "\n"
    if len(payload) > 4 << 20:
        raise ValueError("Catalog exceeds 4 MiB")
    return payload if entries else None


def native_binary():
    metadata = json.loads(invoke("cargo", "metadata", "--format-version=1", "--locked", "--no-deps"))
    target = Path(metadata["target_directory"])
    rustc = invoke("rustc", "-vV")
    native = next((line[6:] for line in rustc.splitlines() if line.startswith("host: ")), "")
    if not re.fullmatch(HOST_TARGET, native):
        raise ValueError("Invalid Rust host target")
    invoke("cargo", "build", "--locked", "--release", "--target", native,
           "--bin", "file-scanner", capture=False, timeout=3600)
    return target / native / "release" / EXE


def main():
    options = parse_options()
    payload = prepare_catalog(options)
    if options.catalog_only:
        with options.catalog_only.open("x", encoding="utf-8") as out:
            out.write(payload)
        print(f"Wrote {len(options.github_release)} release(s) to {options.catalog_only}")
        return
    args = []
    if options.allow_root or options.allow_file:
        args = scopes(options.allow_root, options.allow_file)
    host = f"{platform.system().lower()}-{platform.machine().lower()}"
    binary = (options.binary or native_binary()).expanduser().resolve(strict=True)
    with tempfile.TemporaryDirectory() as directory:
        catalog = Path(directory) / "releases.json"
        if options.release_catalog:
            existing = options.release_catalog.expanduser().resolve(strict=True)
            if not existing.is_file() or existing.stat().st_size > 4 << 20:
                raise ValueError("Expected a regular catalog file up to 4 MiB")
            # Stage a snapshot. The server validates this exact copy at startup.
            shutil.copyfile(existing, catalog)
        elif payload:
            catalog.write_text(payload, encoding="utf-8")
        if catalog.exists():
            args.extend(["--release-catalog", str(catalog)])
        verify(binary, args)
        print(f"Verified {host} stdio server, tool inventory, SHA-256, cached query and single-file access.")
        if options.verify_only:
            return
        root = options.install_dir.expanduser().resolve() / host
        installed = install_file(binary, root, executable=True)
        if catalog.exists():
            args[-1] = str(install_file(catalog, root))
        verify(installed, args)
        register(options.name, installed, args, options.replace)
        print(f"Verified Codex registration for {options.name} at {installed}. Restart existing clients.")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, RuntimeError, EOFError, lzma.LZMAError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Installation failed. {error}")
