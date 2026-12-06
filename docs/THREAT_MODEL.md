# Colonia threat model

Status: first version, written against `main` after PR #56, with the
fixes in PRs #47, #48, #49, #51 and #52 and #57 (O-02)
noted where they matter. Update it in the same
pull request as any change to a trust boundary, a scope rule, an
authorization flag, a signed format, or anything that talks to the network.

This document is about threats to **Colonia itself**: its code, its signing
and authorization material, its dependencies and its release pipeline. How to
report a vulnerability is in [SECURITY.md](../SECURITY.md). The rules for what
Colonia may scan are in `colonia-common` (`ScopeToken`, `assert_in_scope`).

Every claim below points at the code that backs it. Where something is a
gap, it says so and says how bad it is. A threat model that only lists
mitigations is marketing.

## 1. What Colonia is, in one paragraph

A scanner for authorized security testing. An operator holds a signed
`ScopeToken` that lists the domains they may test. `colonia run` enumerates
subdomains (certificate transparency via crt.sh), runs read-only validators
against each host, and for a confirmed candidate has the prover reproduce it
once and write an Ed25519-signed `SignedArtifact`. `colonia-verify` is a
small standalone tool that re-checks an artifact, and with `--replay`
re-issues its recorded GET requests. One active capability exists: SQL
injection confirmation through a local sqlmap REST API, gated by a second,
separate permission.

```mermaid
flowchart LR
    Op([Operator]) -->|scope token, signing key| CLI[colonia run]
    CLI --> Recon[recon]
    CLI --> Val[validator]
    CLI --> Prv[prover]
    Recon -->|HTTPS| CRT[(crt.sh)]
    Recon -->|DNS| DNS[(resolver)]
    Val -->|HTTP, raw TCP, TLS| Tgt[(scan targets)]
    Prv -->|HTTP| Tgt
    Prv -->|HTTP, basic auth| Sqlmap[sqlmapapi 127.0.0.1:8776]
    Sqlmap -->|HTTP, own stack| Tgt
    Val -.->|ambiguous snippets| OAI[(OpenAI API)]
    Prv --> Art[signed artifact + .sig]
    Art --> Ver[colonia-verify]
    Ver -->|--replay, GET only| Tgt
```

## 2. Assets

| # | Asset | Why it matters |
|---|-------|----------------|
| A1 | **The authorization boundary**: the guarantee that every network-touching action was checked against the `ScopeToken` | The product's central promise. Sending traffic to a host nobody authorized is the worst thing this tool can do: legal exposure for the operator, harm to a third party. |
| A2 | Issuer / signing key (Ed25519 seed) | Signs scope tokens (`issue-scope`) and artifacts (`colonia run --signing-key`). Whoever holds it can mint authorization or forge findings. |
| A3 | `ScopeToken` files | Authorization to scan, with an expiry and an optional separate permission for active exploitation. |
| A4 | Signed artifacts and their evidence | The deliverable a client relies on. Integrity is the point. |
| A5 | Target data in evidence, logs and triage payloads | Can contain live secrets (an exposed `.env`), client data, internal hostnames. |
| A6 | `OPENAI_API_KEY` and the sqlmapapi credentials | Spend and access. |
| A7 | The operator's machine and network position | A scanner runs from inside someone's network or cloud account and can reach whatever that position reaches. |
| A8 | The build, release and CI pipeline | A compromised release is a compromised tool run with the operator's authority. |

## 3. Actors

**In scope for this model**

- **Hostile or compromised target** (the primary adversary). The thing being
  scanned is untrusted by definition, and the scanner reads its bytes. It may
  also be a honeypot built to hurt scanners.
- **Network attacker** between the scanner and a target or crt.sh.
- **Third party handed an artifact** who verifies or replays it. They may be
  a client's security team, or someone who built their own self-consistent
  artifact to see what `--replay` will do.
- **Operator error**: wrong domain, expired token, wrong flag. Common, and the
  reason the scope check exists.
- **Supply-chain attacker**: a dependency, a GitHub Action, the release
  pipeline.
- **Malicious or compromised contributor** with push access, for the CI
  secrets question.

**Explicitly out of scope**

- **A malicious operator.** A scope token is accepted only if it was signed
  by an issuer key the operator pinned with `--issuer-pubkey` (O-04, T-35),
  but the operator chooses what to pin. Someone who means to scan what they
  have no right to can pin their own key, sign their own token with
  `colonia issue-scope`, and run. The check therefore protects against bugs,
  hostile targets steering the scanner, honest mistakes, and a token that
  was swapped or forged on its way to the run. It does not stop the person
  holding the command line. Authorization in the legal sense is the
  operator's responsibility; keeping anchors on machines the operator cannot
  edit is what a future control plane is for.
- Compromise of the operator's own machine (it already holds the keys).
- Vulnerabilities in the targets themselves. That is what the tool reports.

## 4. Trust boundaries

| ID | Boundary | Data crossing | Trust |
|----|----------|---------------|-------|
| TB1 | Target to scanner | HTTP responses, raw TCP banners, TLS certificates, zlib-compressed git objects, DNS answers | **Untrusted.** Parsed by validators and the prover. |
| TB2 | crt.sh to recon | Certificate-transparency JSON | Untrusted. Filtered to the requested domain and its subdomains, then each candidate goes through `assert_in_scope` before any I/O (`colonia-recon`). |
| TB3 | Scanner to OpenAI | Target-derived snippets out, a structured verdict back | Third party. The response is a gate, never evidence. |
| TB4 | Scanner to sqlmapapi | Scan config out, results back | Local service, basic auth. Its own HTTP stack then talks to the target, outside Colonia's client. |
| TB5 | Operator files to scanner | Scope token, signing key, issuer public keys | The token is checked against the issuer keys pinned with `--issuer-pubkey` (T-35). The pinned keys and the signing key are trusted as given. |
| TB6 | Artifact file to `colonia-verify` | `SignedArtifact` JSON plus detached `.sig` | Untrusted until verified against an externally supplied public key. |
| TB7 | Repository to CI to release | Source, secrets, built binaries | Controlled by GitHub permissions and workflow design. |

## 5. Threats

Severity is the damage if it happens, judged for the case it applies to, not
the likelihood. **Status**: *Mitigated* means the code enforces it and a test
pins it. *Open* means a gap exists today.

### 5.1 Authorization boundary (A1)

| ID | Threat | Mitigation and evidence | Status |
|----|--------|-------------------------|--------|
| T-01 | Forged or edited scope token | Ed25519 over a canonical JSON encoding of `(domains, issued_at, expires_at, active_exploitation_authorized)`; `assert_in_scope` verifies the signature on every call. Tests tamper with the domain list, the signature and the active flag and expect rejection. Tokens signed before the `chrono`-to-`time` migration still verify and re-sign byte for byte (`scope.rs`, `timestamp.rs`). | Mitigated |
| T-02 | Expired token used | Expiry is checked in `assert_in_scope`; boundary behavior is tested. | Mitigated |
| T-03 | Wildcard or lookalike confusion (`evilexample.com` against `*.example.com`, the apex against a wildcard) | Suffix match is on a `.`-prefixed boundary and the wildcard does not cover the apex; both are tested. | Mitigated |
| T-04 | Active exploitation without explicit permission | Scan permission and active-exploitation permission are separate signed fields. The sqlmap path calls `assert_in_scope` then `assert_active_exploitation_authorized` in both the outer entry and the inner function that talks to sqlmap, and re-checks the host of the target URL. `colonia issue-scope` needs `--allow-active-exploitation`. SQLi proof is `RawExchangeProof`, so `--replay` can never re-inject. | Mitigated |
| T-05 | **Redirect steers the scanner out of scope.** Scope was checked once for the first request; the HTTP client then followed up to ten redirects on its own, so an in-scope host answering `302 Location: http://elsewhere/` made Colonia contact a host no check had seen (a third party, or an internal address). Proved with a wiremock PoC before the fix. | PR #48: `scoped_client` / `replay_client` check every hop against the same token (signature, expiry, `host[:port]`); an uncovered hop is not followed and the 3xx is returned; loops stop at 10 hops. Six regression tests in `colonia-validator/tests/redirect_scope.rs`, plus tests in `scope.rs` and `colonia-verify`. | Mitigated by #48 (merged) |
| T-06 | **Redirect steers sqlmap out of scope.** Same class, active path: sqlmap runs with `batch`, which answers its "follow this redirect?" prompt with yes, and its HTTP stack is outside Colonia's client. | PR #49: scan-start sets `ignoreRedirects`; a test pins that key and the exact option set. Behavior against a real sqlmapapi is checked by the CI fixture job, not locally. | Mitigated by #49 (merged) |
| T-34 | **A host string that only looks in scope.** A wildcard entry matched any string ending in `.example.com`, so `attacker.net/.example.com`, `x@y.example.com`, `%.example.com`, whitespace or an empty label counted as in scope, and scanners interpolate the host into `http://{host}...`. `colonia issue-scope` always issues a wildcard entry, so every token it produced was affected. Found by the property tests. | PR #51: `assert_in_scope` accepts only a plain hostname or IPv4 address with an optional `:port`, every label non-empty; everything else is `OutOfScope`. Unit tests and a property test pin it. | Mitigated by #51 (merged) |
| T-07 | A new probe is added and forgets the scope check | Convention: every network-touching function calls `assert_in_scope` itself and does not trust its caller (see the module docs in `colonia-validator`, `colonia-prover`, `colonia-recon`). Nothing enforces this mechanically. | **Open (O-05)** |
| T-35 | **A token signed by a stranger.** A token carries its own `issuer_pubkey`, so the signature only showed it was self-consistent: anyone who could replace the token file (a CI artifact, a shared drive, a ticket attachment) could sign a token for any domain with a key they had just made, and it verified. | PR #61 (O-04): `--issuer-pubkey <file>` is required on `colonia run` and on `colonia-verify --replay`, repeatable for rotation. The issuer is checked first, then the signature, then expiry, and an unpinned issuer is its own error that names both fingerprints. The loaders take the trust set as a mandatory argument, so omitting it does not compile. There is no environment, config-file or built-in fallback and no "trust any issuer" flag. The run banner and `run-summary.json` (`scope_issuer_fingerprint`) record who authorized the run. Pinned keys are checked to be valid, non-weak Ed25519 points and read only from regular files under 256 bytes. Unit, property and binary tests pin each of these. **Residual:** the operator chooses the anchors, so this does not stop a malicious operator (section 3); a pinned key has no expiry or revocation beyond removing the flag; a key file that arrives through an untrusted channel is trusted as given. | Mitigated by #61 (O-04); residuals listed |

### 5.2 Hostile target (A7, availability)

| ID | Threat | Mitigation and evidence | Status |
|----|--------|-------------------------|--------|
| T-08 | Over-fetching from an exposed `.git` turns a proof into a repository dump | `MAX_OBJECTS_FETCHED = 20` is enforced inside `fetch_object`, not by the callers (`git_walk.rs`). | Mitigated |
| T-09 | Raw TCP probes read unbounded data or hang | Fixed read buffer, connect and I/O timeouts, probes are read-only (PING, hello, `GET /`); evidence stores only the boolean, never the banner (`unauth_services.rs`). | Mitigated |
| T-10 | Slow or stalled responses | One 10 s timeout on the HTTP client. | Mitigated for duration (request rate is a separate gap, see section 6) |
| T-11 | **Decompression bomb.** `fetch_object` inflates attacker-controlled zlib data with `ZlibDecoder::new(..).read_to_end(..)` and no output cap, so a few KB from the target can allocate gigabytes and kill the scanner. | PR #52: inflation is capped at 4 MiB and a body at 1 MiB (refused, not truncated); tests serve a real zlib bomb and pin the boundary. | Mitigated by #52 (merged) |
| T-12 | **Unbounded response bodies.** Validators, prover, recon and `colonia-verify --replay` read bodies with `.text()` / `.bytes()` and no size limit; a target (or crt.sh) can stream until memory runs out. | Every body read goes through `colonia_common::http_body`: a declared `Content-Length` over the cap is refused before any byte is read, and a body with no length, or a false one, is refused the moment it passes the cap (checked before each chunk is kept, so memory is the cap plus one chunk). Scan targets are capped at 8 MiB; crt.sh and the NVD API, which legitimately return a lot, at 64 MiB; the `.git` walk keeps its own 1 MiB. Over the cap is **refused, never truncated**, and every caller turns a refusal into "not confirmed" or an error, so a body that was not read in full is never matched against a fingerprint or signed as evidence. A test per crate serves an oversized body, and the helper's own tests plus the validator and prover tests were mutation-checked (cap removed or off by one, test fails). The 10 s client timeout still bounds how long a slow body can take. | Mitigated by #57 |
| T-13 | **An in-scope name resolves to an internal address.** Whoever controls DNS for an in-scope host (or a hostile target via DNS rebinding) can make it resolve to loopback, RFC1918, link-local or a cloud metadata address; the scanner, running inside the operator's network or cloud account, then probes it. Applies to HTTP, to redirect hops, and to raw TCP probes (`resolve_socket_addrs` in `unauth_services.rs`). | One address policy, `colonia_common::net_policy`, decides what the scanner may connect to. **Default `PublicOnly`**: loopback, RFC 1918, shared (100.64/10) and unique-local addresses are refused. A second class is **never relaxable**, not even with `--allow-private-targets`: link-local, the cloud metadata endpoints (169.254.169.254, 168.63.129.16, 100.100.100.200, 192.0.0.192, `fd00:ec2::254`), unspecified, multicast, broadcast, reserved, documentation and benchmarking ranges, and every IPv6 address outside `2000::/3`; an IPv4-mapped, NAT64 or 6to4 address is judged by the IPv4 address inside it. The policy is enforced where the address is actually dialed, so there is no window between check and connect: every target-facing client is built by `guarded_client_builder`, whose DNS resolver (`GuardedResolver`) applies the policy to the addresses reqwest then connects to, on the first request and on every redirect hop, and drops refused addresses from a mixed answer instead of trusting the first one. The raw TCP probes check every resolved address before dialing. IP literals and numeric host spellings (`2130706433`, `0x7f.1`, `127.1`, `010.0.0.1`) never reach a resolver, so `assert_in_scope` judges them, and a spelling it cannot read unambiguously is refused. System proxy settings are ignored for scan targets (a proxy resolves names itself and would bypass the policy). A clippy `disallowed-methods` rule forbids `reqwest::Client::builder/new` and `reqwest::get` in production code, so a new client cannot skip the policy; the rule already found one unguarded client in the open-redirect probe. sqlmap resolves the target in its own process: Colonia refuses to start a scan unless **every** address the name resolves to is permitted. The policy is runtime state on the `ScopeToken`, not part of what is signed and never read from a token file, so a token cannot grant itself `AllowPrivate`. `--allow-private-targets` (`colonia run`, `colonia-verify --replay`) is the operator's opt-in for fixtures and local labs; it prints a warning and opens only the loopback/private class. Tests: boundary tables and property tests for the classifier (IPv4 against an independent reference, embedded-IPv4 equivalence), resolver tests with a fake lookup and with a real client against a mock server (refused by default, works with the opt-in, redirect hop refused), one test per client entry point (`scoped_client`, `replay_client`, the open-redirect probe and proof, the TLS probe, the TCP probe, `assert_in_scope`), a test that a child process with `HTTP_PROXY` set does not send target traffic to the proxy, and the sqlmap pre-check. 13 mutations (a plain client builder in each of four places, the TCP probe ignoring the policy, the literal check skipped, an unfiltered resolver answer, loopback classified public, default `AllowPrivate`, the sqlmap pre-check removed, metadata made relaxable, `no_proxy` removed) were each caught by a test. **Residual:** sqlmap re-resolves the name itself, so a DNS answer that changes between Colonia's check and sqlmap's lookup (rebinding) is not covered on that path; proxies are not supported for scan targets; under `AllowPrivate` a name that does not resolve on the scanner host is let through with a warning (compose-internal names), under the default it is refused; a sqlmapapi base URL spelled `http://localhost:...` is refused by the default policy (use `127.0.0.1` or the flag). Not verified locally: IPv6 connections (the build host has no IPv6 stack, so IPv6 is covered by classifier tests only), the recovery TLS client (guarded by the lint, not by a runtime test), and the fixture end-to-end job, which runs in CI. | **Mitigated by #59 (O-03); residuals listed** |
| T-14 | Hostile bytes end up in signed JSON | Evidence is serialized as bytes inside JSON and covered by a SHA-256 and a signature, never interpolated into code or a shell. There is no subprocess spawn anywhere in `crates/*/src`. | Mitigated |

### 5.3 Signing and verification (A2, A4)

| ID | Threat | Mitigation and evidence | Status |
|----|--------|-------------------------|--------|
| T-15 | Evidence edited after signing | `evidence_sha256 = SHA-256(proof_evidence)` and an Ed25519 signature over it; `verify` checks both with `verify_strict`. A detached `.sig` covers the whole JSON file, so `finding`, `proof_kind` and `signer_pubkey` are covered too (the table in `artifact.rs` spells out exactly what each signature proves). | Mitigated |
| T-16 | Verifying against a key that ships inside the artifact | `colonia-verify` requires `--pubkey` from outside the file and says why (`colonia-verify/src/lib.rs`). | Mitigated |
| T-17 | A third party hand-builds an artifact so `--replay` fetches an arbitrary URL | `replay` needs a scope token and checks every extracted URL up front, all or nothing; only literal `GET <url> HTTP/1.1` lines are ever extracted, so no other method can be constructed. | Mitigated |
| T-18 | **False `REPLAY PASS`.** An empty live body is a substring of every string, so any empty response (a 204, a bare redirect) counted as matching the recorded evidence. With redirects now stopped, an unfollowed 302 would have turned into a false pass. | PR #48: an empty live body is reported as drift. Test added. | Mitigated by #48 |
| T-19 | Parsers of artifact and token files mishandle hostile input | `RawExchangeProof` framing checks lengths before slicing; `ScopeToken` and `SignedArtifact` go through serde. PR #51 adds property tests for `ScopeToken`, `SignedArtifact`, `RawExchangeProof`, `Timestamp`, the `colonia-verify` loaders and replay parsing, and the `.git` object parsers (randomized with shrinking, not coverage-guided fuzzing). | Mitigated by #51 for the parsers covered |
| T-20 | **Signing key exposed on disk.** `keygen` used `std::fs::write`, so permissions followed the umask (typically world-readable on a shared machine), and `load_signing_key` accepted any file. | `keygen` creates `issuer.key` with mode `0600` (and tightens an existing file to `0600` before writing the key into it); `load_signing_key` refuses, on Unix, a key file with any group or other permission bit, without echoing its contents, and checks the mode on the opened handle, not on the path. Not enforced on Windows (the file is not checked there; NTFS ACLs are not inspected). | **Mitigated by #58 (O-06); Windows unchecked** |

### 5.4 Data handling (A5, A6)

| ID | Threat | Mitigation and evidence | Status |
|----|--------|-------------------------|--------|
| T-21 | Prompt injection through target content reaches the triage model | Snippet is wrapped in per-call randomized delimiters, the system prompt declares it data, output is a strict JSON schema, and a verdict is only a gate (proceed to prove, or drop); the model's reasoning is never copied into evidence (`triage_contract.rs`, `openai_triage.rs`). A fooled model can change whether one candidate is proven, not what gets scanned. | Mitigated, residual accepted |
| T-22 | **Target data leaves the operator's environment.** Snippets of scraped content (which can be a live secret from an exposed `.env`) are sent to OpenAI. The engine used to be enabled just by `OPENAI_API_KEY` being present in the environment, and for an ambiguous `.env` hit `dotenv_triage_context` put the captured `KEY=value` assignments in the message **in full**, secret values included. Client confidentiality terms may forbid this. | **Opt-in.** Triage is off unless `colonia run --triage` is passed. A key in the environment is not consent (a NOTE on stderr says so), and `--triage` without a key is an error before anything is scanned. **Redaction at the only exit.** `build_triage_user_prompt` takes an `EgressContext`, and only `EgressContext::from_context` constructs one, so a raw context cannot become an outgoing message. It replaces secret-shaped values (assignments whose key names a secret, matched by segment so `author` and `monkey` are not; known provider token prefixes; JWTs; PEM private keys; `Bearer`/`Basic` credentials; URL passwords; long high-entropy words) with markers carrying the per-call random suffix, and describes each by length, provider prefix, character classes and placeholder words. A description holds numbers and constants only, never a byte of target text. The same pass covers the technical signal and the hint, and the snippet is capped at 4000 characters after redaction. A value the target already masked (`sk_live_****`) is sent as it is. The system prompt was rewritten so the model judges by the descriptions instead of the values. **Record.** Every message sent, retries and failed attempts included, is kept with its exact text and a SHA-256 of the request body, and written to `OUT/triage-egress.json` (also when nothing was sent, so a run can show that). A banner on stderr states what leaves before the run starts. Tests: the request body a mock server receives holds no secret value, on the first attempt and on the retry; the record matches the bytes sent; 17 egress unit and property tests (a value assigned to a secret-named key, or a provider token in prose, never reaches the prompt, for generated inputs; arbitrary text never panics); five tests of the real binary for the opt-in; 13 mutations (redaction off, signal or hint not scrubbed, cap off, prefixes or password keys not detected, placeholder words dropped, masked values redacted, record not kept, descriptions left out of the prompt, a key in the environment enabling triage, the early key check removed, an empty key accepted) were each caught. **Residual:** detection is pattern based. A secret in none of the recognised shapes, and personal data that is not a secret (names, e-mail addresses), go out unredacted inside the excerpt; `--triage` is the operator's consent to that. A value that is exactly `password`, `passwd` or `secret` is described by name, which discloses it (they are documentation defaults, and the model needs them to tell a placeholder from a credential). How well the model decides on redacted input is measured only by the live eval job in CI, which prints precision and recall but does not gate; it has not been run on this change locally (no API key here). The record is written when the run ends, in the success and the error path alike by construction, but a crash of the process itself loses it. | **Mitigated by #60 (O-07); residuals listed** |
| T-23 | Secrets in artifacts and logs | Raw TCP probes store no banner (T-09); triage reasoning is not stored. An exposed secret that is itself the finding is still recorded as evidence, by design. | Partially mitigated, accepted |
| T-24 | **Fixtures expose deliberately insecure services to the LAN.** `fixtures/docker-compose.yml` published ports as `"6380:6379"` and similar, which binds all host interfaces, including an unauthenticated Redis, an unauthenticated MongoDB and sqlmapapi (basic auth) while the stack was up. | All 17 published ports are now `"127.0.0.1:HOST:CONTAINER"`; `docker compose config` resolves every one to `host_ip: 127.0.0.1`. The CI fixture job runs the whole stack against that binding. Verified in CI, not on a developer machine. | **Mitigated by #58 (O-08)** |
| T-25 | sqlmapapi credentials sent in clear | Fail closed when credentials are missing; default base URL is loopback. A base URL that is plain `http://` to anything other than `localhost` or a loopback IP is refused before any request is made, so basic-auth credentials never leave the machine in clear text; `https://` is accepted for any host. Look-alike hosts (`127.0.0.1.evil.test`, `localhost.evil.test`, userinfo tricks) are refused because the host is parsed, not prefix-matched. | **Mitigated by #58 (O-09)** |
| T-26 | Plain-HTTP probes (`http://{host}`) can be altered on the path | The artifact proves what the scanner saw, unchanged since capture. It does not prove what the target served. | Accepted, documented here |

### 5.5 Supply chain and CI (A8)

| ID | Threat | Mitigation and evidence | Status |
|----|--------|-------------------------|--------|
| T-27 | Vulnerable dependency | `cargo audit` and `cargo deny` on every PR; PR #45 cleared every advisory open at the time and removed unmaintained `chrono` instead of ignoring it. | Mitigated |
| T-28 | Compromised or retagged GitHub Action | PR #47 pins every `uses:` in `ci.yml` to a commit SHA, sets `permissions: contents: read` at the top, and adds Dependabot for `github-actions`. `release.yml` is already pinned and publishes drafts only. | Mitigated by #47 (merged) |
| T-29 | `cargo install cargo-audit` / `cargo-deny` in CI were unpinned | Both are installed with `--version X --locked` (`cargo-audit` 0.23.0, `cargo-deny` 0.22.3) and the version is part of the cache key. A new release of either tool now runs in CI only after a reviewed PR changes the pin. The pin does not update itself (Dependabot does not read `cargo install` arguments), so a stale pin is the residual risk; the RustSec advisory database is fetched fresh on every run, so a stale tool does not mean stale advisories. `release.yml` already pinned `cargo-cyclonedx`. | **Mitigated by #58 (O-10); manual bump** |
| T-30 | CI secret reachable from PR code. The `triage-eval` job puts `OPENAI_API_KEY` in the environment on pull requests; the workflow file itself comes from the PR branch, so anyone who can push a branch can change it to leak the key. Fork PRs do not receive secrets. | Job is path-gated and has minimal `permissions`. | **Open (O-11, Low today, Medium with a team)** |
| T-31 | Release artifacts cannot be traced to a build | SHA-256 checksums and CycloneDX SBOMs ship with each release and the workflow is draft-only (one local experiment produced byte-identical binaries; `RELEASING.md` records it as evidence, not a guarantee). There is no signature or build-provenance attestation. | **Open (O-12), owner decision pending** |
| T-32 | Someone pushes a `v*` tag and triggers a release | Needs a GitHub repository ruleset; it cannot be done from a PR. | **Open (O-13), owner decision pending** |
| T-33 | The "minimal-dependency" re-verifier is not minimal | `colonia-verify` pulls about 175 crates because it depends on `colonia-common` and `reqwest`. A third-party auditor reading "small enough to read in full" gets a long tree. | **Open (O-14, Low)** |

## 6. Open items, ranked

| Rank | ID | Item | Severity | Suggested fix |
|------|----|------|----------|---------------|
| 1 | O-01 | Zlib decompression bomb in `git_walk::fetch_object` | **High** | Fixed in #52 (`Read::take` cap, tested with a real bomb); merged. |
| 2 | O-02 | Unbounded response bodies outside the `.git` walk (validators, prover, recon, `--replay`) | Medium | Fixed in #57: one bounded reader, `colonia_common::http_body`, used by every call site (T-12). |
| 3 | O-03 | No address policy: internal IPs reachable through an in-scope name | Medium | Fixed in #59: default `PublicOnly` policy enforced in the DNS resolver of every target client, in the TCP probes, in `assert_in_scope` for literals and in a sqlmap pre-check; `--allow-private-targets` for fixtures and labs (T-13). Closed when merged; residuals in T-13. |
| 4 | O-04 | Scope token has no issuer trust anchor | Medium (design) | Fixed in #61: `--issuer-pubkey` is required on `colonia run` and `colonia-verify --replay` (T-35). A control plane that distributes anchors the operator cannot edit is still the next step for the malicious-operator case. |
| 5 | O-07 | Triage sends target data to OpenAI whenever the env var exists, and for `.env` hits that data is the live secret values | Medium | Fixed in #60: `--triage` opt-in, secret values replaced by markers and described by shape, a banner and a record of every message (T-22). Closed when merged; residuals in T-22. |
| 6 | O-05 | Scope check is a convention, not enforced | Medium | A test that scans the source tree and fails when a `pub` function taking a `&Client` or `&ScopeToken` lacks an `assert_in_scope` call or an allow-listed reason; or a wrapper type that cannot be constructed without a check. |
| 7 | O-06 | Signing key written world-readable | Low to Medium | Fixed in #58 (mode `0600` on create, refuse a key readable by group or others, as `ssh` does). Unix only. Closed when merged. |
| 8 | O-08 | Fixtures bind all interfaces | Low | Fixed in #58 (`"127.0.0.1:6380:6379"` and the other 16 mappings). Closed when merged. |
| 9 | O-09 | sqlmapapi basic auth over plain HTTP to a non-loopback URL | Low | Fixed in #58 (non-loopback `http://` base URL refused). Closed when merged. |
| 10 | O-10 | Unpinned `cargo-audit` / `cargo-deny` installs | Low | Fixed in #58 (pinned, version in the cache key). The bump is manual; Dependabot cannot track it. Closed when merged. |
| 11 | O-11 | `OPENAI_API_KEY` reachable from PR branch workflow edits | Low now | Move the key to a GitHub environment with a required reviewer. |
| 12 | O-12 | No signed releases or provenance | Medium for external consumers | Owner decision (Sigstore or GitHub artifact attestations). |
| 13 | O-13 | No `v*` tag protection | Medium for external consumers | Owner action in repository settings. |
| 14 | O-14 | `colonia-verify` dependency footprint | Low | Gate `--replay` and `reqwest` behind a feature, or split a tiny artifact crate. |

Also worth stating plainly, with no fix proposed:

- **No rate limiter.** `crates/*/src` contains no semaphore, rate limit or
  back-off. Probes are bounded by a 10 s timeout, not by request rate. On a
  small target the scanner can be a nuisance; that matters for the authorized
  target and for client agreements.
- **Everything runs with the operator's authority.** A bug in a parser
  (T-11, T-12) is a bug in a process that holds the signing key.

## 7. How the threats map to the next work

- **O-01 and O-02** are hostile-input resource bugs that property tests of
  parsers cannot find (they are about how much a parser is allowed to
  consume, not whether it panics); they need size caps, not more tests. The
  parsers themselves are covered by the property tests in #51.
- **O-03, O-04 and O-07** were design changes that change behavior for users.
  O-03 changed what the scanner may connect to and is enforced by the address
  policy (T-13); O-07 made triage opt-in and redacts what it sends (T-22);
  O-04 requires the operator to name the issuer they trust (T-35).
- **O-06, O-08, O-09, O-10** were small, mechanical, and batched in #58.

## 8. Assumptions this model depends on

- The operator is the party responsible for having authorization to test the
  domains in the token.
- The issuer public key given to `--issuer-pubkey` reached the operator
  intact and from the party they mean to trust. The anchor is only as good as
  the channel it came through; Colonia cannot check that.
- The scope-token and artifact formats are stable wire formats; a change to
  what is signed or hashed is a breaking change (see `RELEASING.md`).
- Colonia is run by a person on a workstation or a CI runner, not as a
  multi-tenant service. A hosted control plane would need its own model.
- Fixtures are local, deliberately insecure test targets and are never an
  internet scan target.
