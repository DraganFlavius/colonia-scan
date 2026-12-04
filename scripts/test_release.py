"""Unit tests for scripts/release.py. Run: python3 -m unittest discover -s scripts"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import release

CARGO = """\
[workspace]
members = ["crates/*"]

[workspace.package]
version = "{version}"
"""

CHANGELOG = """\
# Changelog

## [Unreleased]

### Added
- something not shipped yet

## [1.2.3] - 2026-01-02

### Added
- the thing

### Fixed
- another thing

## [1.2.2] - 2026-01-01

### Added
- older thing

[Unreleased]: https://example.invalid/compare/v1.2.3...HEAD
[1.2.3]: https://example.invalid/compare/v1.2.2...v1.2.3
"""


class Fixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.write_repo()

    def write_repo(self, version="1.2.3", changelog=CHANGELOG):
        (self.root / "Cargo.toml").write_text(CARGO.format(version=version))
        (self.root / "CHANGELOG.md").write_text(changelog)
        for doc in ("LICENSE", "README.md", "SECURITY.md"):
            (self.root / doc).write_text(f"{doc} body\n")

    def bins(self, target="x86_64-unknown-linux-musl") -> Path:
        d = Path(self._tmp.name) / f"bin-{target}"
        d.mkdir(exist_ok=True)
        for name in release.BINARIES:
            (d / release._exe(name, target)).write_bytes(f"binary {name}\n".encode() * 50)
        return d


class VersionAndChangelog(Fixture):
    def test_reads_workspace_version(self):
        self.assertEqual(release.workspace_version(self.root), "1.2.3")

    def test_rejects_non_semver_version(self):
        for bad in ("1.2", "01.2.3", "v1.2.3", "1.2.3.4"):
            self.write_repo(version=bad)
            with self.assertRaises(release.ReleaseError, msg=bad):
                release.workspace_version(self.root)

    def test_accepts_prerelease_and_build_metadata(self):
        for good in ("0.1.0", "1.0.0-rc.1", "2.0.0-alpha+build.5"):
            self.write_repo(version=good)
            self.assertEqual(release.workspace_version(self.root), good)

    def test_missing_version_key(self):
        (self.root / "Cargo.toml").write_text("[workspace]\nmembers = []\n")
        with self.assertRaises(release.ReleaseError):
            release.workspace_version(self.root)

    def test_section_body_stops_at_next_heading_and_drops_link_refs(self):
        body = release.changelog_section("1.2.3", self.root)
        self.assertIn("### Added", body)
        self.assertIn("- another thing", body)
        self.assertNotIn("older thing", body)
        self.assertNotIn("not shipped yet", body)
        self.assertNotIn("example.invalid", body)

    def test_last_section_is_readable(self):
        self.assertIn("older thing", release.changelog_section("1.2.2", self.root))

    def test_unreleased_is_not_a_release(self):
        with self.assertRaises(release.ReleaseError):
            release.changelog_section("Unreleased", self.root)

    def test_missing_or_empty_section(self):
        with self.assertRaises(release.ReleaseError):
            release.changelog_section("9.9.9", self.root)
        self.write_repo(changelog="# Changelog\n\n## [1.2.3] - 2026-01-02\n\n## [1.2.2] - 2026-01-01\n- x\n")
        with self.assertRaises(release.ReleaseError):
            release.changelog_section("1.2.3", self.root)

    def test_version_is_matched_exactly_not_by_prefix(self):
        self.write_repo(version="1.2.3", changelog="## [1.2.30] - 2026-01-02\n- x\n")
        with self.assertRaises(release.ReleaseError):
            release.check_tag("v1.2.3", self.root)


class CheckTag(Fixture):
    def test_good_tag(self):
        self.assertEqual(release.check_tag("v1.2.3", self.root), "1.2.3")

    def test_rejections(self):
        for tag in ("1.2.3", "v1.2", "v1.2.4", "vv1.2.3", "v1.2.3-rc.1", ""):
            with self.assertRaises(release.ReleaseError, msg=tag):
                release.check_tag(tag, self.root)

    def test_tag_without_dated_changelog_section(self):
        self.write_repo(version="1.2.4")
        with self.assertRaises(release.ReleaseError):
            release.check_tag("v1.2.4", self.root)


class Packaging(Fixture):
    TARGET = "x86_64-unknown-linux-musl"

    def package(self, out="out", target=None, root=None):
        target = target or self.TARGET
        return release.package(
            target, "1.2.3", self.bins(target), Path(self._tmp.name) / out, root or self.root
        )

    def test_tar_layout_modes_and_zeroed_metadata(self):
        archive = self.package()
        self.assertEqual(archive.name, f"colonia-1.2.3-{self.TARGET}.tar.gz")
        with tarfile.open(archive) as tar:
            members = {m.name: m for m in tar.getmembers()}
        prefix = f"colonia-1.2.3-{self.TARGET}"
        self.assertEqual(
            set(members),
            {
                prefix,  # tarfile strips the trailing slash of a directory entry
                f"{prefix}/CHANGELOG.md",
                f"{prefix}/LICENSE",
                f"{prefix}/README.md",
                f"{prefix}/SECURITY.md",
                f"{prefix}/colonia",
                f"{prefix}/colonia-verify",
            },
        )
        for name, m in members.items():
            self.assertEqual((m.mtime, m.uid, m.gid, m.uname, m.gname), (0, 0, 0, "", ""), name)
        self.assertEqual(members[f"{prefix}/colonia"].mode, 0o755)
        self.assertEqual(members[f"{prefix}/LICENSE"].mode, 0o644)

    def test_gzip_header_carries_no_name_or_time(self):
        header = self.package().read_bytes()[:10]
        self.assertEqual(header[4:8], b"\x00\x00\x00\x00", "gzip mtime must be zero")
        self.assertEqual(header[3] & 0x08, 0, "gzip FNAME flag must be unset")

    def test_tar_is_deterministic_across_runs_dirs_and_source_mtimes(self):
        first = self.package(out="a").read_bytes()
        for path in self.root.iterdir():
            os.utime(path, (1_000_000_000, 1_000_000_000))
        second = self.package(out="b").read_bytes()
        self.assertEqual(hashlib.sha256(first).digest(), hashlib.sha256(second).digest())

    def test_content_change_changes_the_archive(self):
        first = self.package(out="a").read_bytes()
        (self.root / "LICENSE").write_text("different\n")
        self.assertNotEqual(first, self.package(out="b").read_bytes())

    def test_windows_target_is_a_deterministic_zip_with_exe(self):
        target = "x86_64-pc-windows-msvc"
        a = self.package(out="a", target=target)
        self.assertEqual(a.name, f"colonia-1.2.3-{target}.zip")
        with zipfile.ZipFile(a) as z:
            names = z.namelist()
            infos = {i.filename: i for i in z.infolist()}
        prefix = f"colonia-1.2.3-{target}"
        self.assertIn(f"{prefix}/colonia.exe", names)
        self.assertIn(f"{prefix}/colonia-verify.exe", names)
        self.assertEqual(names, sorted(names))
        for info in infos.values():
            self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
        b = self.package(out="b", target=target)
        self.assertEqual(a.read_bytes(), b.read_bytes())

    def test_missing_binary_is_an_error(self):
        bins = self.bins()
        (bins / "colonia-verify").unlink()
        with self.assertRaises(release.ReleaseError):
            release.package(self.TARGET, "1.2.3", bins, Path(self._tmp.name) / "o", self.root)

    def test_missing_license_blocks_the_release(self):
        (self.root / "LICENSE").unlink()
        with self.assertRaisesRegex(release.ReleaseError, "LICENSE"):
            self.package()

    def test_rejects_bad_version(self):
        with self.assertRaises(release.ReleaseError):
            release.package(self.TARGET, "v1", self.bins(), Path(self._tmp.name) / "o", self.root)

    def test_archive_round_trips_binary_bytes(self):
        archive = self.package()
        expected = (self.bins() / "colonia").read_bytes()
        with gzip.open(archive) as gz, tarfile.open(fileobj=io.BytesIO(gz.read())) as tar:
            got = tar.extractfile(f"colonia-1.2.3-{self.TARGET}/colonia").read()
        self.assertEqual(got, expected)


class Sbom(Fixture):
    def write_bom(self, name, bom=None, crate=None):
        crate = crate or name
        d = self.root / "crates" / crate
        d.mkdir(parents=True, exist_ok=True)
        bom = bom if bom is not None else {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": name}},
            "components": [{"name": "serde"}],
        }
        (d / f"{name}_bin.cdx.json").write_text(json.dumps(bom))

    def test_collects_both_binaries_under_release_names(self):
        for name in release.BINARIES:
            self.write_bom(name)
        out = Path(self._tmp.name) / "dist"
        copied = release.collect_sbom("1.2.3", out, self.root)
        self.assertEqual(
            sorted(p.name for p in copied),
            ["colonia-1.2.3-sbom-colonia-verify.cdx.json", "colonia-1.2.3-sbom-colonia.cdx.json"],
        )

    def test_missing_sbom_is_an_error(self):
        self.write_bom("colonia")
        with self.assertRaisesRegex(release.ReleaseError, "colonia-verify"):
            release.collect_sbom("1.2.3", Path(self._tmp.name) / "d", self.root)

    def test_rejects_bad_documents(self):
        self.write_bom("colonia-verify")
        bad = [
            {"bomFormat": "SPDX", "metadata": {"component": {"name": "colonia"}}, "components": [1]},
            {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "other"}}, "components": [1]},
            {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "colonia"}}, "components": []},
        ]
        for bom in bad:
            self.write_bom("colonia", bom)
            with self.assertRaises(release.ReleaseError, msg=str(bom)):
                release.collect_sbom("1.2.3", Path(self._tmp.name) / "d", self.root)

    def test_rejects_unparseable_json(self):
        self.write_bom("colonia-verify")
        d = self.root / "crates" / "colonia"
        d.mkdir(parents=True)
        (d / "colonia_bin.cdx.json").write_text("{not json")
        with self.assertRaisesRegex(release.ReleaseError, "not valid JSON"):
            release.collect_sbom("1.2.3", Path(self._tmp.name) / "d", self.root)


class Checksums(Fixture):
    def test_format_matches_gnu_sha256sum_and_is_sorted(self):
        d = Path(self._tmp.name) / "dist"
        d.mkdir()
        (d / "b.tar.gz").write_bytes(b"bbb")
        (d / "a.zip").write_bytes(b"aaa")
        out = release.write_checksums(d)
        self.assertEqual(
            out.read_text(),
            f"{hashlib.sha256(b'aaa').hexdigest()}  a.zip\n"
            f"{hashlib.sha256(b'bbb').hexdigest()}  b.tar.gz\n",
        )

    def test_rerun_does_not_checksum_itself(self):
        d = Path(self._tmp.name) / "dist"
        d.mkdir()
        (d / "x").write_bytes(b"x")
        first = release.write_checksums(d).read_text()
        self.assertEqual(release.write_checksums(d).read_text(), first)
        self.assertNotIn("SHA256SUMS", first)

    def test_empty_directory_is_an_error(self):
        d = Path(self._tmp.name) / "empty"
        d.mkdir()
        with self.assertRaises(release.ReleaseError):
            release.write_checksums(d)


class RealRepository(unittest.TestCase):
    def test_workspace_version_is_valid_semver(self):
        self.assertRegex(release.workspace_version(), release.SEMVER)

    def test_binaries_list_matches_the_manifests(self):
        manifests = "".join(
            (release.REPO_ROOT / "crates" / c / "Cargo.toml").read_text()
            for c in ("colonia-cli", "colonia-verify")
        )
        for name in release.BINARIES:
            self.assertIn(f'name = "{name}"', manifests)


if __name__ == "__main__":
    unittest.main()
