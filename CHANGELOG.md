# Changelog

All notable changes to Colonia are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with the
project-specific compatibility rules in [RELEASING.md](RELEASING.md): a
change to a **signed or hashed wire format** is always a breaking change.

No version has been tagged yet. Everything below is unreleased and will move
under a dated `## [0.1.0] - YYYY-MM-DD` heading when the first release is cut.

## [Unreleased]

### Added

- **Workspace and shared types** (#2): six crates (`colonia-common`,
  `-recon`, `-validator`, `-prover`, `-verify`, `-cli`). `ScopeToken` and
  `assert_in_scope` are the single authorization primitive for every
  network-touching action; `Finding`, `Candidate` and `SignedArtifact` are
  the shared pipeline types.
- **CI/CD foundation** (#3): `cargo fmt --check`, `cargo clippy -D warnings`,
  `cargo test`, `cargo audit` and `cargo deny` on every pull request, a
  `Justfile` that mirrors them locally, plus `SECURITY.md` and
  `CONTRIBUTING.md`.
- **Milestone 1** (#1, #4 to #10): local vulnerable fixtures; recon
  (certificate-transparency enumeration, then CNAME, A and TXT resolution);
  subdomain-takeover and exposed-`.git` validators; prover with a bounded
  git-object walk, a read-only takeover re-confirmation and Ed25519-signed
  artifacts; `colonia-verify`, a standalone re-verifier, and the root
  `verify.sh`; and the `colonia` CLI (`run`, `keygen`, `issue-scope`).
- **Milestone 2** (#11 to #20): response-hygiene checks (security headers,
  cookies, credentialed CORS reflection, clickjacking, open redirects),
  known-path exposure confirmed by compiled-in fingerprints, DNS hygiene
  (SPF and DMARC), TLS health, read-only unauthenticated probes for Redis,
  MongoDB and Elasticsearch, single-exchange proofs (`HttpReplayProof` and
  `RawExchangeProof`), and the CLI wiring with fixture end-to-end tests.
- **Milestone 3, Val A** (#21 to #29): reflected XSS confirmed with an inert
  marker, SSTI confirmed with safe arithmetic only, and version-banner
  fingerprinting against a curated CVE table with an optional live NVD API
  lookup, each with its proof and CLI wiring.
- **Milestone 3, Val B triage** (#30 to #37): ambiguous fixtures, triage
  contracts and an OpenAI Structured Outputs client, a labeled-set
  evaluation harness with a path-gated CI job, `NeedsProof` routing that is
  gated on the triage engine, and CLI triage.
- **Milestone 3-C, active exploitation** (#38 to #43): a sqlmap API fixture,
  a separate signed permission for active exploitation that is never folded
  into the ordinary scope check, a SQL-injection candidate checker that only
  emits `NeedsProof`, a sqlmap gate with dual guards, and CLI end-to-end
  coverage with an elevated `issue-scope` help text.
- **Proprietary license** (#44): a `LICENSE` file at the repository root
  ("Colonia - Proprietary License", all rights reserved, no license granted
  without a written agreement, with an authorized-testing-only clause) and
  `license-file` declared for the workspace and all six crates.
- **Release engineering**: this changelog, the versioning and compatibility
  policy and release procedure in `RELEASING.md`, a tag-triggered release
  workflow that builds Linux, macOS and Windows binaries and publishes a
  draft release with `SHA256SUMS` and CycloneDX SBOMs, and deterministic
  archive packaging in `scripts/release.py` with its own unit tests.
- Property tests for the parsers of untrusted input (`proptest`, dev-only,
  `std` feature only): `ScopeToken` deserialization and verification
  (including "corrupting a signed token never verifies with different
  contents"), `SignedArtifact`, `RawExchangeProof` framing, `Timestamp`,
  the `colonia-verify` loaders and `--replay` evidence parsing, and the
  `.git` object parsers in `colonia-prover`. These are randomized and
  shrinking, not coverage-guided fuzzing.

### Changed

- Timestamps now use `colonia_common::timestamp::Timestamp`, backed by the
  `time` crate, instead of `chrono` (#45). The JSON text of a timestamp is
  unchanged byte for byte, so every previously issued `ScopeToken` still
  verifies; see "Security" below.
- `Cargo.toml` gains a `[profile.release]` (thin LTO, one codegen unit,
  stripped symbols) used by the release workflow.
- CI is compatible with Dependabot's action-pin updates. The three
  `dtolnay/rust-toolchain` steps that tracked the `stable` branch now pin the
  `master` commit with an explicit `toolchain: stable` input, which is the same
  toolchain; a bump can no longer silently change what they install. The live
  triage eval is skipped, with a message, only for pull requests authored by
  `dependabot[bot]`, because GitHub withholds repository secrets from those
  runs. Every other author, and every push to `main`, still requires
  `OPENAI_API_KEY` and still fails without it.
- **Breaking: `--issuer-pubkey` is required** on `colonia run` and on
  `colonia-verify --replay` (#61, threat-model O-04). Name the public key of
  the issuer you trust: the `issuer.pub` that `colonia keygen` wrote, or your
  issuer's key obtained out-of-band. Repeat the flag to trust several issuers.
  A run without it exits with a message before anything is scanned or any
  directory is created. In the library, `colonia_cli::load_and_verify_scope_token`
  and `colonia_verify::load_scope_token` take a `&colonia_common::trust::TrustAnchors`
  as a second argument, and `ScopeError` gains an `UntrustedIssuer` variant.
  `run-summary.json` gains `scope_issuer_fingerprint`; existing fields are
  unchanged and the scope-token and artifact wire formats are untouched.

### Fixed

- Review remediations for Milestone 1, Milestone 2 and Milestone 3 (#8, #9,
  #19, #27): GET-only replay parsing in `colonia-verify`, a replay scope
  check, and several proof, SPF and TLS documentation and behavior fixes.
- sqlmap runs are stopped when polling times out, and the request URL host is
  pinned to the finding's target (#42).
- The unauthenticated-service probes (Redis, MongoDB, Elasticsearch) dialed
  only the first address a host name resolved to. A name whose first address
  has nothing listening, such as `::1` ahead of `127.0.0.1`, was reported as
  "port closed" even though the service was open, a false negative. They now
  try up to four addresses in resolver order, each with the same 750 ms
  connect limit, and still report nothing when none accepts. Found when the
  fixtures were bound to IPv4 loopback only (#58).

### Security

- **Scope bypass through HTTP redirects, fixed.** A probe checked the host it
  was about to contact against the `ScopeToken`, but the HTTP client then
  followed up to ten redirects on its own, so an in-scope host answering
  `302 Location: http://elsewhere/` made `colonia run` send a request to a host
  the token never covered (an out-of-scope third party, or an internal
  address). Target-facing requests now use `colonia_validator::scoped_client`
  and `colonia-verify --replay` uses `colonia_verify::replay_client`: every
  redirect hop is checked against the token (signature, expiry, `host[:port]`),
  a hop outside it is not followed and the 3xx is returned as it is, and loops
  stop after 10 hops. Redirects within scope still work. crt.sh and the OpenAI
  API are fixed third-party services, not scan targets, and keep an ordinary
  client.
- `colonia-verify --replay` no longer reports an empty live response body
  (a 204, a bare redirect) as matching the recorded evidence: an empty string
  is a substring of everything, so it always counted as a match. It is now
  reported as drift.
- **Triage is opt-in and secret values are not sent (#60, threat model
  O-07).** `colonia run` used to send ambiguous findings to OpenAI whenever
  `OPENAI_API_KEY` was set, and for an exposed `.env` the message carried the
  captured `KEY=value` lines in full, live secrets included. Now: nothing is
  sent unless `--triage` is passed (a key in the environment is not consent;
  `--triage` without a key is an error before anything is scanned). Every
  message goes through `colonia_common::egress`: secret-shaped values
  (assignments to secret-named keys, provider tokens, JWTs, private keys,
  `Bearer`/`Basic` credentials, URL passwords, long high-entropy words) are
  replaced by markers and described only by length, provider prefix, character
  classes and placeholder words; the excerpt is capped at 4000 characters; a
  raw context cannot be turned into a message (the prompt builder takes the
  redacted type). The triage system prompt was rewritten for that input. A
  banner on stderr states what leaves, and every message actually sent
  (retries and failed attempts included) is written, with its exact text and
  a SHA-256 of the request, to `OUT/triage-egress.json`. Detection is pattern
  based: a secret in an unrecognised shape, and personal data that is not a
  secret, are not caught (see T-22 in `docs/THREAT_MODEL.md`).
  **Visible changes:** ambiguous findings are no longer triaged unless
  `--triage` is passed (they fail closed at the prover gate, as they already
  did without a key); with `--triage` the model sees descriptions, not values,
  so its verdicts can differ from before.
- Cleared every RustSec advisory that `cargo audit` and `cargo deny` reported
  on `main` (#45): `rustls` 0.23.47 (RUSTSEC-2026-0346 to 0349),
  `rustls-webpki` 0.103.17 (RUSTSEC-2026-0382), `tokio` 1.54.1
  (RUSTSEC-2026-0386), `url` 2.5.9 (RUSTSEC-2026-0592), `curve25519-dalek`
  5.1.0 (RUSTSEC-2026-0620, on the Ed25519 signing path), and updated
  `quinn-proto`, `quinn-udp` and `webpki-root-certs` plus two yanked crates.
- Active SQL-injection confirmation can no longer be steered off the scoped
  URL by a redirect. sqlmap runs in `batch` mode, which answers its "follow
  this redirect?" prompt with yes, and sqlmap's HTTP stack is outside
  Colonia's own client, so an in-scope host answering
  `302 Location: http://elsewhere/` made sqlmap run injection tests against a
  host the `ScopeToken` never covered. The scan-start request now sets
  `ignoreRedirects`, and a test pins both that key and the exact set of
  options sent.
- Removed the unmaintained `chrono` crate (RUSTSEC-2026-0543) rather than
  adding an advisory ignore. Compatibility with tokens signed before the
  change is covered by tests that re-verify those tokens and reproduce their
  JSON byte for byte.
- CI supply chain: every third-party action in `ci.yml` is pinned to a full
  commit SHA (the release workflow already was), the workflow token is
  read-only by default, and Dependabot proposes the pin updates weekly so they
  do not go stale.
- **Address policy: no connections to internal addresses by default (#59,
  threat model O-03).** Scope was decided by name, so a name in scope that
  resolved to `127.0.0.1`, a private range or a cloud metadata address (for
  example by DNS rebinding) made the scanner probe an internal service from
  inside the operator's network. Every target-facing client is now built by
  `colonia_common::guarded_net::guarded_client_builder`, whose resolver checks
  the addresses that are actually dialed, including on every redirect hop; the
  raw TCP probes check every resolved address; `assert_in_scope` judges IP
  literals and numeric host spellings (`2130706433`, `0x7f.1`, `127.1`); and a
  sqlmap scan is not started unless every address of the target is permitted.
  Loopback, RFC 1918, shared and unique-local addresses are refused by
  default; link-local, the cloud metadata endpoints and other special ranges
  are refused always, even with `--allow-private-targets`. System proxy
  settings are ignored for scan targets. A clippy rule now forbids building a
  plain `reqwest` client in production code, so a new probe cannot skip the
  policy. Residuals (sqlmap re-resolves the name itself; no IPv6 test
  environment) are listed under T-13 in `docs/THREAT_MODEL.md`.
  **Visible changes:** scanning `localhost`, `127.0.0.1` or any private
  address now needs `--allow-private-targets` on `colonia run` (and on
  `colonia-verify --replay` for artifacts recorded against such a host); the
  flag prints a warning; `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` are no longer
  honoured for scan targets (a warning says so if they are set); a sqlmapapi
  URL given as `http://localhost:...` is refused by default, use `127.0.0.1`.
- **Signing key permissions (#58, threat model O-06).** `colonia keygen`
  wrote `issuer.key` with the default umask, which on a shared machine is
  usually readable by every local user, and `--signing-key` loaded any file.
  `keygen` now creates the key with mode `0600` (an existing file is
  tightened to `0600` before the new key is written into it), and `colonia
  run` refuses a key file that has any group or other permission bit, with a
  message that says to run `chmod 600`, without printing the key. The check
  is made on the opened file, so a swap between check and read cannot slip
  past it. **Visible change:** a key created by an earlier build is typically
  `0644` and is now refused until it is `chmod 600`. Unix only; Windows file
  permissions are not checked.
- **sqlmapapi credentials are never sent in clear text to another host
  (#58, threat model O-09).** `SQLMAP_API_BASE_URL` could point at any
  host over plain HTTP, which sends the basic-auth username and password over
  the network. A plain `http://` URL is now accepted only for `localhost` or a
  loopback IP address (checked on the parsed host, so `127.0.0.1.evil.test`
  does not pass); `https://` is accepted for any host. Anything else is
  refused before the first request, with an error that says why.
- **Fixture services bind loopback only (#58, threat model O-08).** All 17
  published ports in `fixtures/docker-compose.yml` are now
  `127.0.0.1:HOST:CONTAINER`, so the deliberately insecure Redis, MongoDB,
  Elasticsearch and sqlmapapi fixtures are no longer reachable from the local
  network while the stack is up.
- **Pinned CI tools (#58, threat model O-10).** `cargo-audit` (0.23.0) and
  `cargo-deny` (0.22.3) are installed with an explicit version and `--locked`,
  and the version is part of the cache key, so a new release of either runs in
  CI only after a reviewed change. The pin is updated by hand; the advisory
  database is still fetched fresh on every run.
- `assert_in_scope` now accepts only a plain hostname (or IPv4 address),
  optionally with `:port`. Before, a wildcard entry such as `*.example.com`
  matched any string that ended with `.example.com`, so
  `attacker.net/.example.com` (or `x@y.example.com`, `%.example.com`, a
  string with whitespace, an empty label) counted as in scope, and the
  scanners interpolate the host they were just cleared for into
  `http://{host}...`. `colonia issue-scope` always issues a wildcard entry, so
  every token it produces was affected. URL syntax, whitespace, control
  characters, brackets, non-ASCII text, empty labels and IPv6 literals are now
  refused as out of scope. Found by the property tests listed under "Added".
- The `.git` walk no longer trusts the size of what a target sends. A loose
  object was zlib-inflated with no output limit, so a few KB from a hostile
  target (or a honeypot) could inflate to gigabytes and kill the scanner, and
  response bodies were read and kept in evidence without a cap. Inflation is
  now capped at 4 MiB (refused, not truncated) and a body at 1 MiB, with
  tests that serve a real zlib bomb and an oversized body, and pin the cap
  boundary exactly. The other call sites that read response bodies were
  listed as open in `docs/THREAT_MODEL.md` (O-02) and are covered by the next
  entry.
- **Unbounded response bodies, fixed (#57, threat model O-02).** Every place that
  read a response body (`text`, `bytes`, `json`) buffered all of it, so a
  scan target, crt.sh or a broken service could stream until the scanner ran
  out of memory; the 10 s client timeout bounds time, not bytes. All of them
  now go through `colonia_common::http_body`, behind the new `bounded-body`
  feature: a declared `Content-Length` over the cap is refused before any byte
  is read, and a body with no length, or a false one, is refused as soon as it
  passes the cap. Caps: 8 MiB for scan targets, the OpenAI API and
  `sqlmapapi`; 64 MiB for crt.sh and the NVD API; the `.git` walk keeps its
  1 MiB. Over the cap is refused, never truncated, so a body that was not read
  in full is never matched against a fingerprint, replayed as evidence or
  signed. Visible change: a page over 8 MiB is no longer scanned (no finding is
  reported for it), and a crt.sh listing over 64 MiB is an error that names
  the cap.

- **Scope tokens are accepted only from a pinned issuer (#61, O-04).** A
  `ScopeToken` carries its own issuer key, so its signature proved only that it
  was self-consistent: anyone who could replace the token file could sign a
  token for any domain with a key they had just made, and `colonia run` and
  `colonia-verify --replay` accepted it. Both now require `--issuer-pubkey` and
  refuse a token from any other issuer, naming both fingerprints. The issuer is
  judged before the signature and expiry. Pinned keys must be valid, non-weak
  Ed25519 points in a regular file under 256 bytes; there is no environment,
  config-file or built-in fallback and no flag that trusts any issuer. The run
  banner and `run-summary.json` record the issuer's fingerprint. This does not
  stop an operator who pins their own key: that needs anchors the operator
  cannot edit (see `docs/THREAT_MODEL.md`, T-35).
