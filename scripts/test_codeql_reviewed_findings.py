"""Retain historical SARIF and exercise retired matching rules in an isolated fixture."""

import argparse
import contextlib
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock


REPOSITORY = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "codeql_review", REPOSITORY / "scripts/codeql-reviewed-findings.py"
)
REVIEW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REVIEW)
HISTORICAL_FIXTURE = REPOSITORY / "scripts/codeql-reviewed-findings-fixture.sarif"
FIXTURE = REPOSITORY / "scripts/codeql-reviewed-findings-fixture-1.23-simulated.sarif"
RAW_FIXTURE = REPOSITORY / "scripts/codeql-reviewed-findings-raw-25c41d9.sarif.gz"
NATIVE_124_FIXTURE = REPOSITORY / "scripts/codeql-reviewed-findings-raw-d16f02c.sarif.gz"
NATIVE_125_FIXTURE = REPOSITORY / "scripts/codeql-reviewed-findings-raw-run-47761353074.sarif.gz"


class ReviewedFindingsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.summary = self.base / "summary.md"
        summary_environment = mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(self.summary)})
        summary_environment.start()
        self.addCleanup(summary_environment.stop)
        self.root = self.base / "repository"
        self.production_policy = REVIEW.load_policy(REPOSITORY)
        self.policy = copy.deepcopy(self.production_policy)
        # Historical matches are enabled only in the temporary test policy.
        # The production policy never matches a retired result.
        self.policy["reviewed_findings"] = self.policy["historical_yara_123_findings"]
        self.test_policy_digest = REVIEW.canonical_digest(self.policy)
        paths = set(self.policy["token_source_inventory"])
        paths.update(self.policy["call_path_sha256"])
        paths.update(["Cargo.toml", "Cargo.lock", ".github/codeql-reviewed-findings.json", "vendor/README.md"])
        for relative in paths:
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPOSITORY / relative, destination)
        (self.root / ".github/codeql-reviewed-findings.json").write_text(
            json.dumps(self.policy)
        )
        self.args = argparse.Namespace(input=self.base / "raw", output=self.base / "upload",
                                       annotated=self.base / "annotated", report=self.base / "report.json")
        self.args.input.mkdir()
        self.sarif = json.loads(FIXTURE.read_text())
        self.save_input(self.sarif)

    def save_input(self, document):
        (self.args.input / "rust.sarif").write_text(json.dumps(document))

    def run_review(self, policy_digest=None):
        self.stdout, self.stderr = io.StringIO(), io.StringIO()
        with (mock.patch.object(REVIEW, "POLICY_DIGEST", policy_digest or self.test_policy_digest),
              contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr)):
            status = REVIEW.process_directory(self.root, self.args)
        report = json.loads(self.args.report.read_text())
        upload = json.loads((self.args.output / "rust.sarif").read_text())
        annotated = json.loads((self.args.annotated / "rust.sarif").read_text())
        return status, report, upload, annotated

    def assert_blocked_without_omissions(self):
        status, report, upload, annotated = self.run_review()
        self.assertEqual(status, 1)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["omitted_count"], 0)
        self.assertEqual(upload, self.sarif)
        self.assertEqual(annotated, self.sarif)
        self.assertIn("blocked", self.stdout.getvalue())
        self.assertTrue(self.stderr.getvalue().strip())

    def test_simulated_123_sarif_is_annotated_and_retains_rule_extensions(self):
        digest = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
        self.assertEqual(digest, "9c18d68126bb8fac0abdc84907c4b9790c10902be5038ae5781646b4614e7061")
        status, report, upload, annotated = self.run_review()
        self.assertEqual(status, 0)
        self.assertEqual(report["raw_count"], 9)
        self.assertEqual(report["omitted_count"], 9)
        self.assertEqual(report["retained_count"], 0)
        self.assertIn("false positives omitted from upload: 9", self.stdout.getvalue())
        self.assertIn("false positives omitted from upload: 9", self.summary.read_text())
        self.assertEqual(self.stderr.getvalue(), "")
        self.assertEqual(upload["runs"][0]["tool"], self.sarif["runs"][0]["tool"])
        self.assertIn("extensions", upload["runs"][0]["tool"])
        self.assertEqual(upload["runs"][0]["results"], [])
        for result in annotated["runs"][0]["results"]:
            suppression = result["suppressions"][-1]
            self.assertEqual(suppression["kind"], "external")
            self.assertEqual(suppression["status"], "accepted")
            self.assertIn("Reviewed false positive:", suppression["justification"])

    def test_historical_fixtures_are_retained_without_omissions(self):
        raw = gzip.decompress(RAW_FIXTURE.read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "156d98c8a2431b19151976ffb50e17a5f3ac6bb9bd0ac1983837beb8d9adc033")
        self.assertEqual(hashlib.sha256(HISTORICAL_FIXTURE.read_bytes()).hexdigest(),
                         "51f52243dbf414e478478854a33e9eaa37427a5d6c6a66592b96806aa5e0f3fa")
        for data in [raw, HISTORICAL_FIXTURE.read_bytes()]:
            with self.subTest(historical_format=data[:30]):
                self.sarif = json.loads(data)
                (self.args.input / "rust.sarif").write_bytes(data)
                status, report, upload, annotated = self.run_review()
                self.assertEqual(status, 0)
                self.assertEqual((report["raw_count"], report["omitted_count"], report["retained_count"]), (9, 0, 9))
                self.assertEqual(upload, self.sarif)
                self.assertEqual(annotated, self.sarif)
                self.assertEqual((self.args.input / "rust.sarif").read_bytes(), data)

    def test_production_policy_keeps_retired_matches(self):
        (self.root / ".github/codeql-reviewed-findings.json").write_text(
            json.dumps(self.production_policy)
        )
        status, report, upload, annotated = self.run_review(REVIEW.POLICY_DIGEST)
        self.assertEqual(status, 0)
        self.assertEqual(report["omitted_count"], 0)
        self.assertEqual(upload, self.sarif)
        self.assertEqual(annotated, self.sarif)

    def test_native_124_results_remain_historical_and_unfiltered(self):
        raw = gzip.decompress(NATIVE_124_FIXTURE.read_bytes())
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "bf1ab8653b4e66596a6719c5d3af3a2393f2fb28990bbe6c0f6109c41239a3a4",
        )
        (self.root / ".github/codeql-reviewed-findings.json").write_text(
            json.dumps(self.production_policy)
        )
        raw_path = self.args.input / "rust.sarif"
        raw_path.write_bytes(raw)
        status, report, upload, annotated = self.run_review(REVIEW.POLICY_DIGEST)
        self.assertEqual(status, 0)
        self.assertEqual((report["raw_count"], report["omitted_count"], report["retained_count"]),
                         (13, 0, 13))
        self.assertEqual(upload, json.loads(raw))
        self.assertEqual(annotated, upload)
        self.assertEqual(raw_path.read_bytes(), raw)

    def test_native_125_matches_leave_every_first_party_result_visible(self):
        raw = gzip.decompress(NATIVE_125_FIXTURE.read_bytes())
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "f8dd1a10f1f2d42bf9e7bc30bfefaff75be731288bf113c0c2bfc9f94f4878f7",
        )
        (self.root / ".github/codeql-reviewed-findings.json").write_text(
            json.dumps(self.production_policy)
        )
        raw_path = self.args.input / "rust.sarif"
        raw_path.write_bytes(raw)
        status, report, upload, annotated = self.run_review(REVIEW.POLICY_DIGEST)
        self.assertEqual(status, 0)
        self.assertEqual((report["raw_count"], report["omitted_count"], report["retained_count"]),
                         (13, 9, 4))
        expected = [
            result for result in json.loads(raw)["runs"][0]["results"]
            if not result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .startswith("vendor/yara-x-1.25.0/")
        ]
        self.assertEqual(upload["runs"][0]["results"], expected)
        self.assertEqual(len(annotated["runs"][0]["results"]), 13)
        self.assertEqual(raw_path.read_bytes(), raw)

    def test_simulated_raw_regions_match_without_altering_input(self):
        # Only path migration is simulated: do not claim a fresh hosted run.
        raw = gzip.decompress(RAW_FIXTURE.read_bytes()).replace(
            b"vendor/yara-x-1.21.0/", b"vendor/yara-x-1.23.0/")
        self.sarif = json.loads(raw)
        (self.args.input / "rust.sarif").write_bytes(raw)
        status, report, upload, annotated = self.run_review()
        self.assertEqual(status, 0)
        self.assertEqual((report["raw_count"], report["omitted_count"], report["retained_count"]), (9, 9, 0))
        self.assertEqual((self.args.input / "rust.sarif").read_bytes(), raw)
        self.assertEqual(upload["runs"][0]["results"], [])
        for original, reviewed in zip(self.sarif["runs"][0]["results"], annotated["runs"][0]["results"]):
            self.assertEqual(reviewed["locations"], original["locations"])
            self.assertEqual(reviewed["suppressions"][-1]["status"], "accepted")

    def assert_unmatched_region(self, region):
        finding = copy.deepcopy(self.sarif["runs"][0]["results"][0])
        finding["locations"][0]["physicalLocation"]["region"] = region
        documents = {"rust.sarif": {"runs": [{"results": [finding]}]}}
        annotated, accepted, keys = REVIEW.annotate_documents(documents, self.policy)
        self.assertEqual(accepted, [])
        self.assertEqual(annotated, documents)
        self.assertEqual(REVIEW.filter_documents(documents, keys), documents)

    def test_explicit_end_line_is_never_defaulted(self):
        region = self.sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        for value in [None, "305", 306, 0, True, 305.0]:
            with self.subTest(endLine=value):
                changed = {**region, "endLine": value}
                self.assertEqual(REVIEW.normalized_region(changed), changed)
                self.assert_unmatched_region(changed)

    def test_missing_end_line_requires_positive_integer_start_line(self):
        region = self.sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        for value in [None, True, "305", 0, -1, 305.0]:
            with self.subTest(startLine=value):
                changed = {key: item for key, item in region.items() if key != "endLine"}
                changed["startLine"] = value
                self.assertEqual(REVIEW.normalized_region(changed), changed)
                self.assert_unmatched_region(changed)
        missing = {key: item for key, item in region.items() if key not in ["startLine", "endLine"]}
        self.assertEqual(REVIEW.normalized_region(missing), missing)
        self.assert_unmatched_region(missing)

    def test_defaulted_region_preserves_every_other_field(self):
        region = self.sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        raw = {key: value for key, value in region.items() if key != "endLine"}
        self.assertEqual(REVIEW.normalized_region(raw), region)
        self.assertNotIn("endLine", raw)
        for changed in [{**raw, "endColumn": 23}, {**raw, "byteOffset": 0},
                        {key: value for key, value in raw.items() if key != "startColumn"}, None]:
            with self.subTest(region=changed):
                self.assert_unmatched_region(changed)

    def test_raw_and_canonical_duplicates_block_every_omission(self):
        raw = json.loads(gzip.decompress(RAW_FIXTURE.read_bytes()).replace(
            b"vendor/yara-x-1.21.0/", b"vendor/yara-x-1.23.0/"))
        self.sarif["runs"][0]["results"].append(raw["runs"][0]["results"][0])
        self.save_input(self.sarif)
        self.assert_blocked_without_omissions()

    def test_new_sensitive_hash_finding_survives_unchanged(self):
        new = copy.deepcopy(self.sarif["runs"][0]["results"][-1])
        new["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/new_authentication.rs"
        new["message"]["text"] = "Sensitive password data is hashed with SHA1."
        self.sarif["runs"][0]["results"].append(new)
        self.save_input(self.sarif)
        status, report, upload, annotated = self.run_review()
        self.assertEqual(status, 0)
        self.assertEqual(report["omitted_count"], 9)
        self.assertEqual(upload["runs"][0]["results"], [new])
        self.assertEqual(annotated["runs"][0]["results"][-1], new)

    def test_changed_tuple_fields_are_never_matched(self):
        for field in ["rule_id", "path", "region", "message"]:
            with self.subTest(field=field):
                finding = copy.deepcopy(self.sarif["runs"][0]["results"][0])
                if field == "rule_id":
                    finding["ruleId"] += "-new-query"
                elif field == "path":
                    finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] += ".new"
                elif field == "region":
                    finding["locations"][0]["physicalLocation"]["region"]["endColumn"] += 1
                else:
                    finding["message"]["text"] += " New data flow."
                documents = {"rust.sarif": {"runs": [{"results": [finding]}]}}
                annotated, accepted, keys = REVIEW.annotate_documents(documents, self.policy)
                self.assertEqual(accepted, [])
                self.assertEqual(annotated, documents)
                self.assertEqual(REVIEW.filter_documents(documents, keys), documents)

    def test_changed_existing_verification_call_path_blocks_every_omission(self):
        path = self.root / "vendor/yara-x-1.25.0/src/modules/utils/crypto.rs"
        path.write_text(path.read_text() + "\n// Changed verification implementation.\n")
        self.assert_blocked_without_omissions()

    def test_added_first_party_caller_blocks_every_omission(self):
        path = self.root / "src/new_authentication.rs"
        path.parent.mkdir(exist_ok=True)
        path.write_text('fn authenticate(cert: Certificate) -> bool { cert.thumbprint == "trusted" }\n')
        self.assert_blocked_without_omissions()

    def test_added_vendor_caller_blocks_every_omission(self):
        path = self.root / "vendor/yara-x-1.25.0/src/new_authentication.rs"
        path.write_text('fn authenticate(cert: Certificate) -> bool { cert.thumbprint == "trusted" }\n')
        self.assert_blocked_without_omissions()

    def test_added_accessor_caller_without_certificate_type_blocks_omissions(self):
        path = self.root / "src/new_authentication.rs"
        path.parent.mkdir(exist_ok=True)
        path.write_text('fn authenticate(item: &mut Parsed) -> bool { item.take_thumbprint() == "trusted" }\n')
        self.assert_blocked_without_omissions()

    def test_inventory_matches_accessors_and_case_changes(self):
        path = self.root / "src/new_accessor.rs"
        path.parent.mkdir(exist_ok=True)
        for call in ["get_thumbprint", "set_thumbprint", "take_thumbprint", "take_ThumbPrint"]:
            with self.subTest(call=call):
                path.write_text(f"fn accessor(item: &mut Parsed) {{ item.{call}(); }}\n")
                self.assertIn("src/new_accessor.rs", REVIEW.source_inventory(self.root))

    def test_source_directories_named_like_caches_are_scanned(self):
        for name in ["target", "node_modules", ".venv"]:
            with self.subTest(directory=name):
                path = self.root / "src" / name / "new_authentication.rs"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fn accessor(item: &mut Parsed) { item.take_thumbprint(); }\n')
                with self.assertRaises(REVIEW.ReviewError):
                    REVIEW.check_sources(self.root, self.policy)
                path.unlink()

    def test_missing_reviewed_source_blocks_every_omission(self):
        (self.root / "vendor/yara-x-1.25.0/src/modules/utils/asn1.rs").unlink()
        self.assert_blocked_without_omissions()

    def test_duplicate_reviewed_finding_blocks_every_omission(self):
        results = self.sarif["runs"][0]["results"]
        results.append(copy.deepcopy(results[0]))
        self.save_input(self.sarif)
        self.assert_blocked_without_omissions()

    def test_manifest_expansion_blocks_every_omission(self):
        path = self.root / ".github/codeql-reviewed-findings.json"
        self.policy["reviewed_findings"].append(copy.deepcopy(self.policy["reviewed_findings"][0]))
        path.write_text(json.dumps(self.policy))
        self.assert_blocked_without_omissions()

    def test_changed_yara_graph_blocks_every_omission(self):
        path = self.root / "Cargo.lock"
        text = path.read_text().replace('name = "yara-x"\nversion = "1.25.0"',
                                        'name = "yara-x"\nversion = "1.23.0"')
        path.write_text(text)
        self.assert_blocked_without_omissions()

    def test_vendor_record_must_match_the_vendored_archive(self):
        previous = {"published_crate_sha256": "46490aa1d13df1247f106e9620f4221fc8a13b351a9aeef5a34a9b0eaafd78cb",
                    "upstream_commit": "ff2052503a06d660e71fb5acac4d4c43334c4b86", "version": "1.24.0"}
        for field, value in previous.items():
            with self.subTest(field=field):
                policy = copy.deepcopy(self.policy)
                policy["vendor"][field] = value
                with self.assertRaisesRegex(REVIEW.ReviewError, "vendor/README.md"):
                    REVIEW.check_vendor_record(self.root, policy)
        REVIEW.check_vendor_record(self.root, self.policy)

    def test_changed_vendor_archive_record_blocks_every_omission(self):
        path = self.root / "vendor/README.md"
        path.write_text(path.read_text().replace(self.policy["vendor"]["upstream_commit"], "0" * 40))
        self.assert_blocked_without_omissions()

    def test_query_improvement_may_remove_reviewed_findings(self):
        self.sarif["runs"][0]["results"] = []
        self.save_input(self.sarif)
        status, report, upload, annotated = self.run_review()
        self.assertEqual(status, 0)
        self.assertEqual(report["omitted_count"], 0)
        self.assertEqual(upload, self.sarif)
        self.assertEqual(annotated, self.sarif)

    def test_missing_input_fails_without_creating_filtered_results(self):
        (self.args.input / "rust.sarif").unlink()
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = REVIEW.process_directory(self.root, self.args)
        self.assertEqual(status, 1)
        self.assertIn("No raw SARIF inputs found", stderr.getvalue())
        self.assertFalse(self.args.output.exists())
        self.assertEqual(json.loads(self.args.report.read_text())["omitted_count"], 0)


if __name__ == "__main__":
    unittest.main()
