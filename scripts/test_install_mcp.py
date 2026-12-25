"""Offline regression checks for scripts/install-mcp.py."""
import hashlib
import io
import json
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

    def test_scope_and_idempotent_publication(self):
        self.assertEqual(INSTALL["scopes"]([], [self.path]), ["--allow-file", str(self.path)])
        with self.assertRaises(ValueError):
            INSTALL["scopes"]([], [self.root])
        dest = INSTALL["install_file"](self.path, self.root, True)
        self.assertEqual(dest, INSTALL["install_file"](self.path, self.root, True))
        self.assertEqual(dest.parent.name, SHA)
        dest.write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            INSTALL["install_file"](self.path, self.root, True)

    def test_registration_requires_explicit_replacement_and_verifies_readback(self):
        # Only the local shim is invoked. Never write to a user's configuration.
        calls = []
        entries = [{"name": "scanner", "transport": {"type": "http"}}]

        def add(cmd, **kwargs):
            calls.append(cmd)
            entries[0] = dict(name=cmd[3], enabled=True, transport=dict(
                type="stdio", command=cmd[5], args=cmd[6:]))

        args = ["--allow-root", str(self.root)]
        with patch("subprocess.check_output", side_effect=lambda *a, **kw: json.dumps(entries)), \
                patch("subprocess.run", side_effect=add):
            with self.assertRaises(ValueError):
                INSTALL["register"]("scanner", self.path, args, False)
            INSTALL["register"]("scanner", self.path, args, True)
            INSTALL["register"]("scanner", self.path, args, False)
        self.assertEqual(calls, [["codex", "mcp", "add", "scanner", "--",
                                  str(self.path), "mcp-stdio", *args]])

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
