from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sandbox.distribution_manifest import validate_distribution


class DistributionManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.readme_bytes = b"sample package bytes\n"
        (self.root / "README.md").write_bytes(self.readme_bytes)
        version = {
            "schema": "cloud-agent-cloud-sandbox.version",
            "version": "1.2.3-rc.1",
            "channel": "candidate",
            "installer_version": 2,
            "source_repository": "owner/package",
            "source_branch": "main",
            "notes": "test fixture",
        }
        self.version_bytes = (json.dumps(version, indent=2) + "\n").encode("utf-8")
        (self.root / "VERSION.json").write_bytes(self.version_bytes)
        manifest = {
            "schema": "cloud-agent-cloud-sandbox.distribution-manifest",
            "manifest_version": 1,
            "distribution_repository": "owner/package",
            "distribution_branch": "main",
            "published_at_utc": "2026-12-06T10:00:00Z",
            "source_commit": "a" * 40,
            "version": "1.2.3-rc.1",
            "channel": "candidate",
            "files": {
                "README.md": hashlib.sha256(self.readme_bytes).hexdigest(),
                "VERSION.json": hashlib.sha256(self.version_bytes).hexdigest(),
            },
        }
        self.write_manifest(manifest)
        self.tracked = ["README.md", "VERSION.json", "DISTRIBUTION_MANIFEST.json"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_manifest(self, manifest: dict) -> None:
        (self.root / "DISTRIBUTION_MANIFEST.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )

    def manifest(self) -> dict:
        return json.loads((self.root / "DISTRIBUTION_MANIFEST.json").read_text(encoding="utf-8"))

    def validate(self) -> dict:
        return validate_distribution(
            self.root,
            tracked_paths=self.tracked,
            expected_repository="owner/package",
            expected_branch="main",
        )

    def test_valid_package_passes(self) -> None:
        report = self.validate()
        self.assertEqual(report["status"], "success", report["errors"])
        self.assertEqual(report["checked_files"], 2)

    def test_actual_file_hash_mismatch_fails(self) -> None:
        (self.root / "README.md").write_bytes(b"tampered\n")
        report = self.validate()
        self.assertEqual(report["status"], "failed")
        self.assertTrue(any("README.md: SHA-256 mismatch" in error for error in report["errors"]))

    def test_version_mismatch_fails_even_when_file_hash_is_updated(self) -> None:
        manifest = self.manifest()
        manifest["version"] = "1.2.4-rc.1"
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("version mismatch" in error for error in report["errors"]))

    def test_channel_mismatch_fails(self) -> None:
        manifest = self.manifest()
        manifest["channel"] = "stable"
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("channel mismatch" in error for error in report["errors"]))

    def test_missing_manifest_entry_fails(self) -> None:
        manifest = self.manifest()
        del manifest["files"]["README.md"]
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("README.md" in error and "missing from" in error for error in report["errors"]))

    def test_untracked_manifest_entry_fails(self) -> None:
        manifest = self.manifest()
        manifest["files"]["ghost.txt"] = hashlib.sha256(b"ghost").hexdigest()
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("ghost.txt" in error and "not tracked" in error for error in report["errors"]))

    def test_distribution_manifest_cannot_hash_itself(self) -> None:
        manifest = self.manifest()
        manifest["files"]["DISTRIBUTION_MANIFEST.json"] = "0" * 64
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("must not include its own" in error for error in report["errors"]))

    def test_version_json_must_be_in_manifest(self) -> None:
        manifest = self.manifest()
        del manifest["files"]["VERSION.json"]
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("VERSION.json is missing" in error for error in report["errors"]))

    def test_wrong_repository_fails(self) -> None:
        report = validate_distribution(
            self.root,
            tracked_paths=self.tracked,
            expected_repository="another/repo",
            expected_branch="main",
        )
        self.assertTrue(any("repository mismatch" in error for error in report["errors"]))

    def test_naive_timestamp_fails(self) -> None:
        manifest = self.manifest()
        manifest["published_at_utc"] = "2026-12-06T10:00:00"
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("published_at_utc" in error for error in report["errors"]))

    def test_unsafe_path_fails(self) -> None:
        manifest = self.manifest()
        manifest["files"]["../outside.txt"] = hashlib.sha256(b"outside").hexdigest()
        self.write_manifest(manifest)
        report = self.validate()
        self.assertTrue(any("unsafe package path" in error for error in report["errors"]))

    def test_duplicate_json_key_fails(self) -> None:
        (self.root / "DISTRIBUTION_MANIFEST.json").write_text(
            '{"schema":"one","schema":"two"}', encoding="utf-8"
        )
        report = self.validate()
        self.assertEqual(report["status"], "failed")
        self.assertTrue(any("duplicate JSON key" in error for error in report["errors"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
