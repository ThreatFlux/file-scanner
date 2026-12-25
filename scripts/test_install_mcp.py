"""Offline regression checks for scripts/install-mcp.py."""
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

INSTALL = runpy.run_path(str(Path(__file__).with_name("install-mcp.py")))
SAMPLE = b"sample executable fixture"
SHA = hashlib.sha256(SAMPLE).hexdigest()


class Installer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "fixture"
        self.path.write_bytes(SAMPLE)
        home = patch.dict(os.environ, CODEX_HOME=str(self.root))
        home.start()
        self.addCleanup(home.stop)

    def save_entry(self, entry, extra=""):
        transport = entry["transport"]
        text = ("[mcp_servers.scanner]\ncommand=" + json.dumps(transport["command"], ensure_ascii=False)
                + "\nargs=" + json.dumps(transport["args"], ensure_ascii=False) + "\n" + extra)
        (self.root / "config.toml").write_text(text, encoding="utf-8")

    def test_relative_and_absolute_codex_home_match_saved_unicode_entry(self):
        command = str(self.root / "🧪" / "file-scanner")
        entry = dict(transport=dict(command=command, args=["mcp-stdio", "--allow-file", command]))
        self.save_entry(entry)
        for home in (self.root.name, str(self.root)):
            with self.subTest(home=home), patch.dict(os.environ, CODEX_HOME=home), \
                    patch.dict(INSTALL["saved_entry"].__globals__, ROOT=self.root.parent), \
                    patch("shutil.which", return_value=str(self.path)):
                options = INSTALL["tool_options"]("codex", True)
                self.assertEqual(options["env"]["CODEX_HOME"], str(self.root))
                self.assertEqual(INSTALL["saved_entry"]("scanner"), entry["transport"])

    def test_scope_and_idempotent_publication(self):
        self.assertEqual(INSTALL["scopes"]([], [self.path]),
                         ["--require-canonical-scope", "--allow-file", str(self.path)])
        with self.assertRaises(ValueError):
            INSTALL["scopes"]([], [self.root])
        dest = INSTALL["install_file"](self.path, self.root, True)
        self.assertEqual(dest, INSTALL["install_file"](self.path, self.root, True))
        self.assertEqual(dest.parent.name, SHA)
        dest.write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            INSTALL["install_file"](self.path, self.root, True)

    def test_registration_requires_explicit_grants_even_with_environment_roots(self):
        with self.assertRaisesRegex(ValueError, "--allow-root"):
            INSTALL["scopes"]([], [])
        for flags in ([], ["--replace"]):
            err = io.StringIO()
            with patch.dict(os.environ, FILE_SCANNER_ALLOWED_ROOTS=str(self.root)), \
                    patch("sys.argv", ["install-mcp.py", *flags]), redirect_stderr(err), \
                    self.assertRaises(SystemExit):
                INSTALL["parse_options"]()
            self.assertIn("--allow-root or --allow-file", err.getvalue())
        with patch("sys.argv", ["install-mcp.py", "--verify-only"]):
            self.assertTrue(INSTALL["parse_options"]().verify_only)

    def test_pinned_scope_is_validated_as_part_of_the_startup_arguments(self):
        validate = INSTALL["SMOKE"]["validate_scope_args"]
        args = INSTALL["scopes"]([self.root], [self.path])
        self.assertEqual(args, ["--require-canonical-scope", "--allow-root", str(self.root),
                                "--allow-file", str(self.path)])
        validate(args)
        for invalid in (args[:1], args[:1] + args, args + ["--no-cache", str(self.root)]):
            with self.assertRaises(ValueError):
                validate(invalid)

    def test_registration_requires_explicit_replacement_and_verifies_readback(self):
        # Only the local shim is invoked. Never write to a user's configuration.
        calls = []
        entries = [dict(name="scanner", enabled=True, transport=dict(
            type="stdio", command=str(self.path), args=["mcp-stdio"]))]

        self.save_entry(entries[0])

        def fake_cli(*argv, **kwargs):
            if argv[2] == "list":
                return json.dumps(entries)
            if argv[2] == "get":
                return json.dumps(dict(entries[0], enabled_tools=None, disabled_tools=None,
                                       startup_timeout_sec=None, tool_timeout_sec=None))
            cmd = list(argv)
            calls.append(cmd)
            entries[0] = dict(name=cmd[3], enabled=True, transport=dict(
                type="stdio", command=cmd[5], args=cmd[6:]))
            self.save_entry(entries[0])

        args = ["--allow-root", str(self.root)]
        with patch.dict(INSTALL["register"].__globals__, invoke=fake_cli):
            with self.assertRaises(ValueError):
                INSTALL["register"]("scanner", self.path, args, False)
            INSTALL["register"]("scanner", self.path, args, True)
            INSTALL["register"]("scanner", self.path, args, False)
        self.assertEqual(calls, [["codex", "mcp", "add", "scanner", "--",
                                  str(self.path), "mcp-stdio", *args]])

    def test_process_operations_are_limited_to_the_installer(self):
        for cmd in [
                ("other", "--version"), ("cargo", "run"), ("codex", "mcp", "remove", "scanner"),
                ("codex", "mcp", "get", "--wrong", "--json"),
                ("codex", "mcp", "get", "scanner", "--json", "--other"),
                ("codex", "mcp", "add", "--wrong", "--", str(self.path), "mcp-stdio"),
                ("cargo", "build", "--locked", "--release", "--target", "../other", "--bin", "file-scanner")]:
            with self.assertRaises(ValueError):
                INSTALL["invoke"](*cmd)

    def test_smoke_uses_the_absolute_executable_even_when_cwd_is_ignored(self):
        exe = self.root / INSTALL["EXE"]
        exe.write_bytes(SAMPLE)
        with patch("subprocess.Popen", side_effect=RuntimeError("launch intercepted")) as launch:
            with self.assertRaisesRegex(RuntimeError, "launch intercepted"):
                INSTALL["SMOKE"]["run_session"](str(exe), self.root, self.root, [])
        self.assertEqual(launch.call_args.kwargs.get("executable"), str(exe.resolve()))
        self.assertFalse(launch.call_args.kwargs["shell"])

    def test_supported_tools_launch_with_fixed_operations(self):
        from unittest.mock import AsyncMock
        exe = self.root / INSTALL["EXE"]
        exe.write_bytes(SAMPLE)
        child = AsyncMock()
        child.communicate.return_value = (b"ok", b"")
        child.returncode = 0
        calls = [("rustc", "-vV"), ("cargo", "metadata", "--format-version=1", "--locked", "--no-deps"),
                 ("cargo", "build", "--locked", "--release", "--target", "aarch64-apple-darwin", "--bin", "file-scanner"),
                 ("codex", "mcp", "list", "--json"),
                 ("codex", "mcp", "get", "scanner", "--json"),
                 ("codex", "mcp", "add", "scanner", "--", str(exe), "mcp-stdio", "--allow-root", str(self.root))]
        with patch("asyncio.create_subprocess_exec", return_value=child) as start, \
                patch("shutil.which", return_value=str(exe)):
            for cmd in calls:
                self.assertEqual(INSTALL["invoke"](*cmd), "ok")
                self.assertEqual(start.call_args.args, cmd)
            with self.assertRaises(ValueError):
                INSTALL["invoke"](*calls[-1][:-2], "--no-cache", "bad")
            self.assertEqual(start.call_count, len(calls))

    def test_release_requires_a_digest_and_checks_archive_before_use(self):
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr("bin/scanner", SAMPLE)
            archive.writestr("other", b"unrelated")
        data = self.path.read_bytes()
        spec = ("owner/repo", "v1", "release.zip", "bin/scanner")
        metadata = dict(tag_name="v1", assets=[dict(name="release.zip", size=len(data))])

        def release(asset):
            with patch.dict(INSTALL["release_entry"].__globals__,
                            github=lambda url: io.BytesIO(json.dumps(metadata).encode()
                                                       if "api.github.com/" in url else asset)):
                return INSTALL["release_entry"](*spec)
        with self.assertRaises(ValueError):
            release(data)
        metadata["assets"][0]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
        with self.assertRaises(ValueError):
            release(data[:-1] + b"!")
        entry = release(data)
        self.assertEqual(entry["sha256"], SHA)
        self.assertEqual(entry["asset_sha256"], hashlib.sha256(data).hexdigest())

    def test_replace_even_if_existing_stdio_command_matches(self):
        args = ["--allow-root", str(self.root)]
        transport = dict(type="stdio", command=str(self.path), args=["mcp-stdio", *args])
        old = dict(name="scanner", enabled=True, transport=transport)
        self.save_entry(old)
        calls = []

        def fake_cli(*argv, **kwargs):
            calls.append(argv)
            if argv[2] == "get":
                return json.dumps(dict(old, enabled_tools=None, disabled_tools=None,
                                       startup_timeout_sec=None, tool_timeout_sec=None))

        with patch.dict(INSTALL["register"].__globals__, configured=lambda _: old, invoke=fake_cli):
            INSTALL["register"]("scanner", self.path, args, True)
        self.assertEqual([call[2] for call in calls], ["get", "add", "get"])
        self.assertEqual(calls[0], ("codex", "mcp", "get", "scanner", "--json"))
        self.assertEqual(calls[2], calls[0])

    def test_replacement_never_drops_an_isolation_choice(self):
        args = INSTALL["scopes"]([self.root], [])
        for settings in (dict(env={"FILE_SCANNER_ISOLATION": "bwrap"}),
                         dict(env={"FILE_SCANNER_ISOLATION": "*****"}),
                         dict(env_vars=["FILE_SCANNER_ISOLATION"]),
                         dict(args=["mcp-stdio", "--isolation", "bwrap"]),
                         dict(args=["mcp-stdio", "--isolation=bwrap"]),
                         dict(command="/usr/bin/bwrap")):
            old = {"name": "scanner", "enabled": True, "transport": {"type": "stdio", **settings}}
            with self.subTest(settings=settings), patch.dict(
                    INSTALL["register"].__globals__, configured=lambda _: old,
                    invoke=lambda *a, **kw: self.fail("attempted to change an isolated registration")):
                with self.assertRaisesRegex(ValueError, "manual"):
                    INSTALL["register"]("scanner", self.path, args, True)

    def test_direct_upgrade_checks_the_previous_installed_build(self):
        publish = INSTALL["install_file"]
        first = publish(self.path, self.root, True)
        self.path.write_bytes(b"new build")
        second = publish(self.path, self.root, True)
        transport = dict(command=str(first), args=["mcp-stdio", "--allow-root", str(self.root)])
        self.assertTrue(INSTALL["direct_registration"](transport, second))
        first.write_bytes(b"changed")
        self.assertFalse(INSTALL["direct_registration"](transport, second))

    def test_replace_refuses_wrappers_without_running_them(self):
        args = INSTALL["scopes"]([self.root], [])
        commands = [
            ("sh", ["-c", "exec /opt/file-scanner mcp-stdio --isolation bwrap"]),
            (str(self.root / "proxy"), ["mcp-stdio", *args]),
            ("env", [str(self.path), "mcp-stdio", *args]),
        ]
        for program, argv in commands:
            old = dict(name="scanner", transport=dict(type="stdio", command=program, args=argv))
            with self.subTest(program=program), patch.dict(
                    INSTALL["register"].__globals__, configured=lambda _: old,
                    invoke=lambda *a, **kw: self.fail("wrapper must not be replaced")):
                with self.assertRaisesRegex(ValueError, "manual"):
                    INSTALL["register"]("scanner", self.path, args, True)

    def test_bwrap_operators_get_manual_instructions_before_preflight(self):
        err = io.StringIO()
        with patch.dict(os.environ, FILE_SCANNER_ISOLATION="bwrap"), \
                patch("sys.argv", ["install-mcp.py", "--allow-root", str(self.root), "--verify-only"]), \
                redirect_stderr(err), self.assertRaises(SystemExit):
            INSTALL["parse_options"]()
        self.assertIn("manual", err.getvalue())
        self.assertIn("--isolation bwrap", err.getvalue())

    def test_replacement_refuses_custom_commands_and_unrelated_transports(self):
        for transport in (dict(type="http", url="https://example.org"),
                          dict(type="stdio", command=str(self.path), args=["mcp-stdio", "--no-cache"])):
            old = dict(name="scanner", enabled=True, transport=transport)
            with self.subTest(transport=transport), patch.dict(
                    INSTALL["register"].__globals__, configured=lambda _: old,
                    invoke=lambda *a, **kw: self.fail("unexpected modification")):
                with self.assertRaisesRegex(ValueError, "manual"):
                    INSTALL["register"]("scanner", self.path, ["--allow-root", str(self.root)], True)

    def test_replacement_checks_settings_after_writing_too(self):
        args = ["--allow-root", str(self.root)]
        entry = dict(name="scanner", enabled=True, enabled_tools=None, disabled_tools=None,
                     transport=dict(type="stdio", command=str(self.path), args=["mcp-stdio", *args]),
                     startup_timeout_sec=None, tool_timeout_sec=None)
        operations = []
        self.save_entry(entry)

        def fake_cli(*argv, **kwargs):
            operations.append(argv[2])
            if argv[2] == "get":
                return json.dumps(dict(entry, enabled_tools=[] if "add" in operations else None))

        with patch.dict(INSTALL["register"].__globals__, configured=lambda _: entry, invoke=fake_cli):
            with self.assertRaisesRegex(RuntimeError, "replacement"):
                INSTALL["register"]("scanner", self.path, args, True)
        self.assertEqual(operations, ["get", "add", "get"])

    def test_replacement_rejects_stale_settings_hidden_by_list(self):
        args = ["--allow-root", str(self.root)]
        transport = dict(type="stdio", command=str(self.path), args=["mcp-stdio", *args])
        entry = dict(name="scanner", enabled=True, transport=transport, enabled_tools=None,
                     disabled_tools=None, startup_timeout_sec=None, tool_timeout_sec=None)
        for stale in [dict(enabled_tools=["read_hex"]), dict(enabled_tools=[]), dict(enabled=False),
                      dict(transport=dict(transport, command="sh")), dict(name="changed"),
                      dict(disabled_tools=["read_hex"]), dict(tool_timeout_sec=10),
                      dict(startup_timeout_sec=3), dict(transport=dict(transport, cwd=str(self.root))),
                      dict(transport=dict(transport, env={"DUMMY": "old"})),
                      dict(transport=dict(transport, env_vars=["DUMMY"]))]:
            def read_only(*argv, saved=stale, **kwargs):
                self.assertEqual(argv[2], "get", "preflight must refuse before any write")
                return json.dumps({**entry, **saved})

            with self.subTest(stale=stale), patch.dict(
                    INSTALL["register"].__globals__, configured=lambda _: entry, invoke=read_only):
                with self.assertRaisesRegex(RuntimeError, "replacement"):
                    INSTALL["register"]("scanner", self.path, args, True)

    def test_saved_custom_settings_hidden_from_get_are_never_overwritten(self):
        args = ["--allow-root", str(self.root)]
        entry = dict(name="scanner", enabled=True, enabled_tools=None, disabled_tools=None,
                     startup_timeout_sec=None, tool_timeout_sec=None, transport=dict(
                         type="stdio", command=str(self.path), args=["mcp-stdio", *args]))

        def read_only(*argv, **kwargs):
            self.assertEqual(argv[2], "get")
            return json.dumps(entry)

        for extra in ["required = true", "future_setting = 1", "enabled = false"]:
            self.save_entry(entry, extra)
            with self.subTest(extra=extra), patch.dict(
                    INSTALL["register"].__globals__, configured=lambda _: entry, invoke=read_only):
                with self.assertRaisesRegex(RuntimeError, "settings"):
                    INSTALL["register"]("scanner", self.path, args, True)

    def test_replacement_refuses_a_saved_entry_missing_from_list(self):
        entry = dict(transport=dict(command=str(self.path), args=["mcp-stdio"]))
        self.save_entry(entry, "required = true")
        with patch.dict(INSTALL["register"].__globals__, configured=lambda _: None,
                        invoke=lambda *a, **kw: self.fail("unexpected write")):
            with self.assertRaisesRegex(RuntimeError, "settings"):
                INSTALL["register"]("scanner", self.path, ["--allow-root", str(self.root)], True)

    def test_saved_settings_are_checked_after_replacement(self):
        args = ["--allow-root", str(self.root)]
        entry = dict(name="scanner", enabled=True, enabled_tools=None, disabled_tools=None,
                     startup_timeout_sec=None, tool_timeout_sec=None, transport=dict(
                         type="stdio", command=str(self.path), args=["mcp-stdio", *args]))
        self.save_entry(entry)

        def fake_cli(*argv, **kwargs):
            if argv[2] == "add":
                self.save_entry(entry, "required = true")
            return json.dumps(entry)

        with patch.dict(INSTALL["register"].__globals__, configured=lambda _: entry, invoke=fake_cli):
            with self.assertRaisesRegex(RuntimeError, "settings"):
                INSTALL["register"]("scanner", self.path, args, True)

    def test_tar_checks_expanded_metadata_before_parsing(self):
        for mode in ("w", "w:gz", "w:bz2", "w:xz"):
            with tarfile.open(self.path, mode, format=tarfile.PAX_FORMAT) as archive:
                item = tarfile.TarInfo("scanner")
                item.pax_headers = {"comment": "fixture" * 1024}
                item.size = len(SAMPLE)
                archive.addfile(item, io.BytesIO(SAMPLE))
            with self.subTest(mode=mode):
                self.assertEqual(INSTALL["member_hash"](self.path, "scanner"), SHA)
                with patch.dict(INSTALL["tar_member_hash"].__globals__, MAX_BYTES=2048), \
                        patch.object(tarfile, "open", side_effect=AssertionError("oversized TAR reached parser")):
                    with self.assertRaisesRegex(ValueError, "TAR"):
                        INSTALL["member_hash"](self.path, "scanner")

    def test_tar_counts_trailing_data_after_last_member(self):
        with tarfile.open(self.path, "w:gz") as archive:
            item = tarfile.TarInfo("scanner")
            item.size = len(SAMPLE)
            archive.addfile(item, io.BytesIO(SAMPLE))
        with patch.dict(INSTALL["tar_member_hash"].__globals__, MAX_BYTES=2048):
            with self.assertRaisesRegex(ValueError, "TAR"):
                INSTALL["member_hash"](self.path, "scanner")

    def test_catalog_uses_utf8_bytes_and_rejects_unicode_controls(self):
        for label in ["é" * 129, "v1\u0085foo"]:
            with patch.dict(INSTALL["release_entry"].__globals__,
                            github=lambda _: self.fail("invalid label reached the network")):
                with self.assertRaises(ValueError):
                    INSTALL["release_entry"]("owner/repo", label, "release.zip", "-")

    def test_zip_and_tar_path_and_link_checks(self):
        with zipfile.ZipFile(self.path, "w") as archive:
            link = zipfile.ZipInfo("link")
            link.external_attr = 0o120777 << 16
            archive.writestr(link, "outside")
        for name in ["/absolute", "../outside", "file/../child", "missing", "link"]:
            with self.assertRaises(ValueError):
                INSTALL["member_hash"](self.path, name)
        with tarfile.open(self.path, "w:gz") as archive:
            item = tarfile.TarInfo("bin/scanner")
            item.size = len(SAMPLE)
            archive.addfile(item, io.BytesIO(SAMPLE))
            link = tarfile.TarInfo("link")
            link.type = tarfile.SYMTYPE
            link.linkname = "bin/scanner"
            archive.addfile(link)
        self.assertEqual(INSTALL["member_hash"](self.path, "bin/scanner"), SHA)
        with self.assertRaises(ValueError):
            INSTALL["member_hash"](self.path, "link")


if __name__ == "__main__":
    unittest.main()
