# Releasing Colonia

This document is the contract between the maintainers and anyone who
consumes a Colonia release: what the version number promises, how a release
is cut, how to verify what you downloaded, and what is **not** promised yet.

## Versioning

Colonia uses [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).
While the major version is `0`, a **breaking change bumps the minor version**
and everything else bumps the patch version. From `1.0.0` on the usual rules
apply.

### What counts as breaking

Because Colonia produces evidence that third parties verify later, the
compatibility surface is larger than the Rust API. A change is breaking if it
alters any of the following:

1. **Signed or hashed wire formats.**
   - The bytes a `ScopeToken` signs: field order, and the JSON text of
     `issued_at` / `expires_at` (see `colonia_common::timestamp`).
   - `SignedArtifact` JSON, `evidence_sha256`, and both evidence encodings
     (NUL-delimited HTTP replay text and length-prefixed raw exchange).
   - The detached `.sig` file that covers an artifact's raw JSON bytes.

   The rule: **a token or artifact produced by any released version must
   still verify under every later version of the same major line.** A change
   that cannot keep that promise needs a major bump (minor while on `0.x`),
   a migration note in the changelog, and an explicit entry under
   `### Security`.
2. **Serialized names and report schemas:** `VulnClass` variant names,
   `run-summary.json` fields and the mechanism-family roll-up.
3. **The command line:** subcommands, flags, defaults and exit codes of
   `colonia` and `colonia-verify`.
4. **The minimum supported Rust version** (`rust-version`), when building from
   source: raising it is noted under `### Changed`.

Compatibility of (1) is enforced by tests, not by convention: see the
pre-migration token fixtures in `crates/colonia-common/src/scope.rs`.

## Cutting a release

1. Make sure `main` is green.
2. Open a pull request (target `main`) that:
   - sets `[workspace.package].version` in the root `Cargo.toml`;
   - refreshes `Cargo.lock` with `cargo check --workspace --locked` after
     running `cargo update --workspace` (only the workspace crates' own
     versions should change);
   - moves the `[Unreleased]` entries of `CHANGELOG.md` under a new
     `## [X.Y.Z] - YYYY-MM-DD` heading and leaves an empty `[Unreleased]`.

   Because it changes `Cargo.toml` and `Cargo.lock`, this pull request also
   runs the `Release` workflow as a dry run: every target is built and the
   assets are assembled and checksummed, and nothing is published. A pull
   request that changes only `CHANGELOG.md` does not start a dry run; the
   changelog is checked against the tag in step 4, before anything is built.
3. After it merges, tag the merge commit and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "Colonia vX.Y.Z"
   git push origin vX.Y.Z
   ```
4. The `Release` workflow checks that the tag, the workspace version and the
   changelog agree, builds every target, generates the SBOMs and checksums,
   and creates a **draft** GitHub release. Nothing is public yet.
5. Review the draft (notes, archives, `SHA256SUMS`, SBOMs) and publish it.

If the workflow fails on a tag, delete the tag, fix the cause on `main`, and
re-tag; never move a published tag.

## What a release contains

| File | What it is |
|---|---|
| `colonia-X.Y.Z-x86_64-unknown-linux-musl.tar.gz` | Statically linked Linux binaries (any x86-64 distribution, no glibc requirement) |
| `colonia-X.Y.Z-aarch64-apple-darwin.tar.gz` | macOS on Apple silicon |
| `colonia-X.Y.Z-x86_64-pc-windows-msvc.zip` | Windows on x86-64 |
| `colonia-X.Y.Z-sbom-colonia.cdx.json`, `colonia-X.Y.Z-sbom-colonia-verify.cdx.json` | CycloneDX 1.5 SBOM per shipped binary; lists the dependencies of every platform, so one file covers all three archives |
| `SHA256SUMS` | SHA-256 of every file above |

Each archive holds `colonia`, `colonia-verify`, `LICENSE`, `README.md`,
`CHANGELOG.md` and `SECURITY.md`. A client's security team only needs
`colonia-verify` to re-check an artifact; building from source (`verify.sh`)
remains available.

## Verifying a download

Download the archive and `SHA256SUMS` from the same release, then:

```sh
# Linux
sha256sum --check --ignore-missing SHA256SUMS
# macOS
shasum -a 256 --check --ignore-missing SHA256SUMS
```

```powershell
# Windows: compare against the matching line of SHA256SUMS
Get-FileHash .\colonia-X.Y.Z-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

A matching checksum proves the file is the one the release published. It does
**not** prove who published it; see the next section.

## What is and is not promised

Promised, and covered by tests in `scripts/test_release.py`:

- The archive wrapper is deterministic: sorted entries, zeroed timestamps,
  numeric owner 0, no embedded names. Packaging identical inputs twice gives
  identical bytes.
- A release cannot be cut with a tag that disagrees with `Cargo.toml` or
  without a dated changelog section, and an archive cannot be built without
  `LICENSE`.
- Builds use `--locked`, the exact toolchain pinned in the workflow, and
  remap build paths out of the binaries.

**Not promised yet:**

- **Bit-for-bit reproducible release binaries.** One local experiment found
  the two binaries byte-identical when built from two different directories
  (`x86_64-unknown-linux-gnu`, same toolchain, same `RUSTFLAGS` path
  remapping). That was not repeated on the three release targets or on a
  second machine, so it is evidence, not a guarantee, and it is not claimed.
- **Signed provenance.** Checksums are published, but no signature or build
  attestation ties the files to this repository's workflow. GitHub artifact
  attestations need a public repository or GitHub Enterprise Cloud, and
  keyless signing (Sigstore) writes the repository name to a public
  transparency log; both are decisions for the repository owner, so neither
  is switched on here.
- Linux on ARM and macOS on Intel binaries.

## Recommended repository settings

These cannot be set from a pull request and are listed so they are not
forgotten: protect `v*` tags (a repository ruleset that blocks deletion and
force-push of tags), and require review for changes under `.github/workflows/`.
