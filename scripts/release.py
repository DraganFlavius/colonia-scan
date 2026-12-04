#!/usr/bin/env python3
"""Release helper for Colonia: version checks, deterministic packaging, checksums.

Standard library only, so the exact same code runs on the Linux, macOS and
Windows release runners and on a developer laptop. Every subcommand is
covered by `scripts/test_release.py`.

    release.py version
    release.py check-tag   <tag>
    release.py notes       <version>
    release.py package     --target T --version V --bin-dir D --out O
    release.py collect-sbom --version V --out O
    release.py checksums   <dir>

Why a script and not inline workflow shell: the release workflow is
exercised on a tag push, which is rare. Keeping the logic here lets it be
unit-tested on every change instead of being discovered broken on release day.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import shutil
import os
import re
import stat
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Binaries shipped in every archive (`[[bin]]` names in the crate manifests).
BINARIES = ("colonia", "colonia-verify")
# Files that must exist at the repository root and ship in every archive. A
# release that silently omits the license or the security policy is a defect,
# so a missing file is an error, not a skipped entry.
DOCS = ("LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md")

# SemVer 2.0.0 (https://semver.org), the official regular expression.
SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


class ReleaseError(Exception):
    """A release precondition failed; the message is shown to the operator."""


# --------------------------------------------------------------------------
# Version and changelog
# --------------------------------------------------------------------------


def workspace_version(root: Path = REPO_ROOT) -> str:
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    try:
        version = manifest["workspace"]["package"]["version"]
    except KeyError as exc:
        raise ReleaseError("Cargo.toml has no [workspace.package].version") from exc
    if not SEMVER.match(version):
        raise ReleaseError(f"workspace version {version!r} is not valid SemVer")
    return version


def changelog_section(version: str, root: Path = REPO_ROOT) -> str:
    """Body of the `## [version] - date` section of CHANGELOG.md."""
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.compile(
        rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}[ \t]*$", re.MULTILINE
    )
    match = heading.search(text)
    if not match:
        raise ReleaseError(
            f"CHANGELOG.md has no '## [{version}] - YYYY-MM-DD' section; "
            "move the [Unreleased] entries under a dated heading first"
        )
    rest = text[match.end() :]
    next_heading = re.search(r"^## \[", rest, re.MULTILINE)
    body = rest[: next_heading.start()] if next_heading else rest
    # Drop link-reference definitions (`[x]: https://...`) that trail the file.
    body = re.sub(r"^\[[^\]]+\]:\s+\S+\s*$", "", body, flags=re.MULTILINE)
    body = body.strip()
    if not body:
        raise ReleaseError(f"CHANGELOG.md section for {version} is empty")
    return body + "\n"


def check_tag(tag: str, root: Path = REPO_ROOT) -> str:
    """Tag must be `v<workspace version>` and have a dated changelog section."""
    if not tag.startswith("v"):
        raise ReleaseError(f"tag {tag!r} must start with 'v'")
    version = tag[1:]
    if not SEMVER.match(version):
        raise ReleaseError(f"tag {tag!r} is not v<SemVer>")
    declared = workspace_version(root)
    if version != declared:
        raise ReleaseError(
            f"tag {tag!r} does not match the workspace version {declared!r} in Cargo.toml"
        )
    changelog_section(version, root)
    return version


# --------------------------------------------------------------------------
# Packaging
# --------------------------------------------------------------------------


def is_windows_target(target: str) -> bool:
    return "windows" in target


def _exe(name: str, target: str) -> str:
    return name + (".exe" if is_windows_target(target) else "")


def _collect(target: str, bin_dir: Path, root: Path) -> list[tuple[str, Path, int]]:
    """(archive-relative name, source path, unix mode), sorted by name."""
    entries: list[tuple[str, Path, int]] = []
    for name in BINARIES:
        src = bin_dir / _exe(name, target)
        if not src.is_file():
            raise ReleaseError(f"expected binary not found: {src}")
        entries.append((_exe(name, target), src, 0o755))
    for name in DOCS:
        src = root / name
        if not src.is_file():
            raise ReleaseError(f"required file missing from the repository root: {name}")
        entries.append((name, src, 0o644))
    return sorted(entries, key=lambda e: e[0])


def package(
    target: str,
    version: str,
    bin_dir: Path,
    out_dir: Path,
    root: Path = REPO_ROOT,
) -> Path:
    """Create `colonia-<version>-<target>.(tar.gz|zip)` in `out_dir`.

    The archive wrapper is deterministic: sorted entries, zeroed timestamps,
    uid/gid 0 and no embedded file name or user name. Packaging the same
    inputs twice yields identical bytes. (That is a statement about the
    archive only; see RELEASING.md for what is and is not claimed about the
    binaries inside it.)
    """
    if not SEMVER.match(version):
        raise ReleaseError(f"{version!r} is not valid SemVer")
    entries = _collect(target, bin_dir, root)
    prefix = f"colonia-{version}-{target}"
    out_dir.mkdir(parents=True, exist_ok=True)
    if is_windows_target(target):
        archive = out_dir / f"{prefix}.zip"
        _write_zip(archive, prefix, entries)
    else:
        archive = out_dir / f"{prefix}.tar.gz"
        _write_tar_gz(archive, prefix, entries)
    return archive


def _write_tar_gz(archive: Path, prefix: str, entries) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        directory = tarfile.TarInfo(prefix + "/")
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        tar.addfile(directory)
        for name, src, mode in entries:
            data = src.read_bytes()
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    with archive.open("wb") as handle:
        # filename="" keeps the source name out of the gzip header; mtime=0
        # keeps the clock out of it.
        with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=0, compresslevel=9) as gz:
            gz.write(raw.getvalue())


def _write_zip(archive: Path, prefix: str, entries) -> None:
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, src, mode in entries:
            info = zipfile.ZipInfo(f"{prefix}/{name}", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # fixed, so the host OS cannot change the bytes
            info.external_attr = (stat.S_IFREG | mode) << 16
            z.writestr(info, src.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


# --------------------------------------------------------------------------
# SBOM
# --------------------------------------------------------------------------


def collect_sbom(version: str, out_dir: Path, root: Path = REPO_ROOT) -> list[Path]:
    """Copy the per-binary CycloneDX files into `out_dir` under release names.

    `cargo cyclonedx --describe binaries` writes `<bin>_bin.cdx.json` next to
    the crate manifest. Each file is validated before it is shipped: an SBOM
    that is empty or is not CycloneDX is worse than none, because consumers
    will trust it.
    """
    if not SEMVER.match(version):
        raise ReleaseError(f"{version!r} is not valid SemVer")
    out_dir.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for name in BINARIES:
        found = sorted((root / "crates").glob(f"*/{name}_bin.cdx.json"))
        if len(found) != 1:
            raise ReleaseError(
                f"expected exactly one SBOM for {name}, found {len(found)}; "
                f"run `cargo cyclonedx --describe binaries` for its crate first"
            )
        try:
            bom = json.loads(found[0].read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ReleaseError(f"{found[0]} is not valid JSON: {exc}") from exc
        if bom.get("bomFormat") != "CycloneDX":
            raise ReleaseError(f"{found[0]} is not a CycloneDX document")
        if bom.get("metadata", {}).get("component", {}).get("name") != name:
            raise ReleaseError(f"{found[0]} does not describe {name}")
        if not bom.get("components"):
            raise ReleaseError(f"{found[0]} lists no components")
        dest = out_dir / f"colonia-{version}-sbom-{name}.cdx.json"
        shutil.copyfile(found[0], dest)
        copied.append(dest)
    return copied


# --------------------------------------------------------------------------
# Checksums
# --------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums(directory: Path) -> Path:
    """Write `SHA256SUMS` (GNU `sha256sum -c` format) for every file in `directory`."""
    out = directory / "SHA256SUMS"
    files = sorted(p for p in directory.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    if not files:
        raise ReleaseError(f"no files to checksum in {directory}")
    lines = [f"{sha256_file(p)}  {p.name}\n" for p in files]
    out.write_text("".join(lines), encoding="utf-8", newline="\n")
    return out


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version", help="print the workspace version")

    p = sub.add_parser("check-tag", help="verify a tag against Cargo.toml and CHANGELOG.md")
    p.add_argument("tag")

    p = sub.add_parser("notes", help="print the CHANGELOG section for a version")
    p.add_argument("version")

    p = sub.add_parser("package", help="build a deterministic release archive")
    p.add_argument("--target", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--bin-dir", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)

    p = sub.add_parser("collect-sbom", help="validate and collect per-binary CycloneDX SBOMs")
    p.add_argument("--version", required=True)
    p.add_argument("--out", required=True, type=Path)

    p = sub.add_parser("checksums", help="write SHA256SUMS for a directory")
    p.add_argument("directory", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "version":
            print(workspace_version())
        elif args.command == "check-tag":
            check_tag(args.tag)
            print(f"ok: {args.tag} matches Cargo.toml and CHANGELOG.md")
        elif args.command == "notes":
            sys.stdout.write(changelog_section(args.version))
        elif args.command == "package":
            archive = package(args.target, args.version, args.bin_dir, args.out)
            print(f"{archive} sha256={sha256_file(archive)}")
        elif args.command == "collect-sbom":
            for path in collect_sbom(args.version, args.out):
                print(path)
        elif args.command == "checksums":
            print(write_checksums(args.directory).read_text(encoding="utf-8"), end="")
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUTF8", "1")
    sys.exit(main())
