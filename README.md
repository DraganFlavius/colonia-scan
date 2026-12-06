# Colonia

Colonia is a scope-checked recon → validate → prove → verify pipeline for
finding specific, deterministic, evidence-backed classes of external attack
surface on domains you are authorized to test.

Every finding Colonia reports comes with **cryptographic, independently
verifiable proof** — not just "we think this is vulnerable." The pipeline
never claims or registers anything it finds; it only observes and proves.

## What it detects (by mechanism)

### Milestone 1

- **Exposed `.git` directories** — an unauthenticated `.git/HEAD` (and
  usually the rest of the repository) reachable over HTTP.
- **Subdomain takeovers** — a CNAME pointing at a de-provisioned
  third-party resource (a GitHub Pages site, an S3 bucket, …) that an
  attacker could claim and serve content from, under your domain.

### Milestone 2

- **Response hygiene** — missing/weak security headers, insecure
  session cookies, CORS that reflects an attacker `Origin` *with*
  credentials, clickjacking (framing not denied), and open redirects.
- **Known-path exposure** — reachable secrets/config (`.env`), backups,
  admin UIs, API docs, and directory listings, confirmed by
  compiled-in `PathFingerprint`s rather than status-200-alone.
- **DNS hygiene** — missing SPF and/or DMARC, SPF `+all` / unqualified
  `all` (pass any sender), and DMARC `p=none`. Softfail (`~all`) is
  treated as an intentional policy and is not flagged. There is no
  Docker DNS fixture; checks go through the existing `DnsResolve` seam.
- **TLS health** — deprecated protocol versions (TLS 1.0 / 1.1) and
  certificate trust/expiry problems (expired, expiring soon, self-signed,
  chain validation failure). Cipher-suite inspection is out of scope.
- **Unauthenticated network services** — Redis, MongoDB, and
  Elasticsearch that accept a **read-only** probe (`PING` / `hello` /
  `GET /`) without authentication. Nothing in this path writes.

### Milestone 3 (Val A)

- **Reflected XSS** — an inert `<colonia-xss-probe-{uuid}>` marker is
  echoed into an HTML response with raw `<` / `>` intact (exact
  unescaped reflection). Attribute-context breakouts are out of scope
  for this wave.
- **Server-side template injection** — safe arithmetic markers only
  (`{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`); flagged only when the
  expression evaluates at the injection point (canary sandwich). No
  object-access / RCE payloads are ever sent.
- **Vulnerable software version** — `Server:` banner extraction matched
  via live NVD CVE API 2.0 when `NVD_API_KEY` is set (CPE query; key in
  the `apiKey` header; paced + 429 backoff), otherwise the curated
  `colonia-hardcoded-known-cves` table. Evidence labels which source
  actually matched (`nvd-api` vs `colonia-hardcoded-known-cves`). Proof
  re-confirms the live banner as `raw-exchange`; CVE IDs are labeled
  matched-at-detection.

`VulnClass` stays a flat, exhaustive enum (one variant per class —
twenty classes across M1–M3 Val A). `run-summary.json` still counts per
class and also rolls those counts into the mechanism families above
(`exposed-git`, `subdomain-takeover`, `response-hygiene`,
`known-path-exposure`, `dns-hygiene`, `tls-health`,
`unauthenticated-network-service`, `reflected-xss`,
`server-side-template-injection`, `vulnerable-software-version`).

## Releases

Tagged releases ship prebuilt `colonia` and `colonia-verify` binaries for
Linux (static), macOS (Apple silicon) and Windows, with `SHA256SUMS` and
CycloneDX SBOMs. See [CHANGELOG.md](CHANGELOG.md) for what changed and
[RELEASING.md](RELEASING.md) for the versioning and compatibility policy, how
to verify a download, and what is not promised yet.

## How it fits together

| Crate | Job |
|---|---|
| [`colonia-common`](crates/colonia-common) | Every type shared across the pipeline: `ScopeToken`/`assert_in_scope` (the one authorization primitive everything else is built on), `Finding`, `Candidate`, `SignedArtifact`, and the `DnsResolve` trait. See its `CONTRACT.md` for the full contract. |
| [`colonia-recon`](crates/colonia-recon) | Turns an authorized domain into scope-checked DNS facts: certificate-transparency enumeration, then CNAME-chain, A-record, and TXT resolution. |
| [`colonia-validator`](crates/colonia-validator) | Turns recon output into confirmed `Candidate`s: takeover fingerprint, exposed `.git`, the five Milestone 2 checks, plus Milestone 3 reflected XSS, SSTI, and version-banner fingerprinting. |
| [`colonia-prover`](crates/colonia-prover) | Turns a confirmed `Candidate` into a signed `SignedArtifact`: bounded git-object walk, read-only takeover re-confirmation, or a single-exchange M2/M3 proof (`HttpReplayProof` / `RawExchangeProof`). |
| [`colonia-verify`](crates/colonia-verify) | An independent, minimal-dependency re-verifier for a `SignedArtifact` — built so a third party (a client's own security team) can audit the signing scheme without trusting this project's own say-so. |
| [`colonia-cli`](crates/colonia-cli) | The `colonia` binary: ties the above into one `colonia run`, plus `colonia keygen`/`colonia issue-scope` local dev tooling. |

`assert_in_scope` is called before **every** network-touching action,
everywhere in this workspace, with no way to opt out — see
`crates/colonia-common/src/scope.rs`'s module doc for the full rationale.

## Quickstart: the local fixture

The local, deliberately-vulnerable, Docker-based fixture (`fixtures/`)
lets the whole pipeline be exercised safely, without pointing it at
anything on the real Internet. Milestone 1 hosts sit on **8081** (exposed
`.git`) and **8082** (dangling GitHub Pages 404). Milestone 2 adds
response-hygiene **8083/8084**, known-paths **8085**, self-signed TLS
**8543**, unauthenticated Redis **6380**, and unauthenticated Mongo
**27018**. Milestone 3 Val A adds XSS **8086/8087**, SSTI **8088/8089**,
and version-banner **8090/8091**. Milestone 3 Val B adds deliberately
ambiguous triage hosts on **8092** (JSON XSS context) and **8093**
(placeholder vs real-shaped secrets). DNS hygiene has no container — tests
inject canned TXT via `FakeDnsResolve`.

```bash
# 1. Build everything once.
cargo build --workspace

# 2. Bring up the fixture and confirm it's healthy.
docker compose -f fixtures/docker-compose.yml up -d
bash fixtures/verify.sh

# 3. Generate a throwaway local signing identity and self-sign a scope
#    token -- LOCAL DEV TOOLS ONLY, see "Scope and safety" below and each
#    command's own --help text. This part works against the compiled
#    binary directly, no fixture-specific caveats:
./target/debug/colonia keygen --out ./keys
./target/debug/colonia issue-scope \
  --domain colonia.test --days 1 \
  --key ./keys/issuer.key --out ./scope.json
```

**Running the full pipeline against this fixture specifically** needs one
more piece that a bare `colonia run` invocation doesn't have: the fixture
publishes services on non-standard host ports (not the 80/443 a real
`colonia run --domain your-authorized-domain.com ...` targets implicitly),
and `/etc/hosts`-style local DNS has no way to express a CNAME record —
which the takeover check needs to see. `colonia-cli`'s own module
doc (`crates/colonia-cli/src/lib.rs`) and its end-to-end test's module doc
(`crates/colonia-cli/tests/e2e.rs`) explain this in full; that test *is*
the fixture-based, full pipeline walkthrough, run the same way in CI:

```bash
# Runs `colonia keygen` + `colonia issue-scope` for real, then calls the
# exact same `run_pipeline` function `colonia run` calls, against the
# real running fixture over real HTTP/TLS/TCP, then a real colonia-verify
# PASS check on every artifact produced (M1 + each M2 mechanism + each
# M3 Val A class: reflected XSS, SSTI, vulnerable software version).
COLONIA_CLI_E2E_TESTS=1 cargo test -p colonia-cli --test e2e -- --include-ignored --nocapture
```

Pointing the compiled `colonia run` at the fixture (or any host on loopback or
a private network) needs `--allow-private-targets`; the end-to-end test sets
the same opt-in in code.

Against a **real** authorized target (a domain you have documented,
written authorization to test, reachable on its normal ports), the
compiled binary needs nothing extra:

```bash
./target/debug/colonia issue-scope --domain your-authorized-domain.com \
  --days 1 --key ./keys/issuer.key --out ./scope.json
./target/debug/colonia run --domain your-authorized-domain.com \
  --scope-token ./scope.json --issuer-pubkey ./keys/issuer.pub --out ./out
./verify.sh ./out/artifact-<finding-id>.json ./out/artifact-<finding-id>.sig ./out/prover.pub
```

See `fixtures/README.md` for what the fixture actually is and how it was
built.

## Scope and safety

**Colonia must only ever be pointed at a domain the operator running it
has documented, explicit, written authorization to test.** There is no
"just try it against a random domain to see what happens" mode:

- Every network-touching function anywhere in this workspace requires a
  signed `ScopeToken` and calls `assert_in_scope` before doing anything —
  see `crates/colonia-common/src/scope.rs`. An out-of-scope host is
  rejected, not queried.
- **Internal addresses are refused by default.** A name that is in scope but
  resolves to loopback, a private (RFC 1918), shared or unique-local address is
  not connected to, and addresses that are never a legitimate target
  (link-local, cloud metadata such as `169.254.169.254`, multicast, reserved
  ranges) are refused even when you opt in. This covers HTTP, redirect hops,
  the TLS and TCP probes and sqlmap. To scan the local fixture or a lab on a
  private network, pass `--allow-private-targets` to `colonia run` (and to
  `colonia-verify --replay` for artifacts recorded against such a host); it
  opens only the loopback/private class and prints a warning. System proxy
  settings are ignored for scan targets. See T-13 in
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
- **Nothing is sent to a third party unless you ask.** Ambiguous findings
  (Val B) are judged by OpenAI's triage model only when you pass `--triage`
  to `colonia run` (and `OPENAI_API_KEY` is set); a key in the environment is
  not consent. What is sent is a redacted excerpt: secret values are replaced
  by markers and described by length, provider prefix and character classes,
  never sent, and every message is recorded in `OUT/triage-egress.json`.
  Detection is pattern based, so check your client's terms first. See T-22 in
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
- A scope token is accepted only from an issuer you name. `colonia run` and
  `colonia-verify --replay` require `--issuer-pubkey <file>` (repeat it to
  trust several issuers): the public key of whoever issued the token,
  obtained out-of-band, never taken from the token itself, whose signature
  alone proves only that it is self-consistent. A token from any other issuer
  is refused before anything is scanned. This keeps a swapped or forged token
  from being used; it does not stop an operator who pins their own key. See
  `docs/THREAT_MODEL.md` (T-35).
- `colonia keygen` and `colonia issue-scope` are **local development
  tools only**, clearly marked as such in their own `--help` text. A
  real deployment's signing identity and scope-token issuance must be
  managed entirely outside this codebase, by a real, out-of-band,
  authorized process — not a one-line local CLI command. `keygen` writes
  `issuer.key` with mode `0600`, and `colonia run` refuses a key file that
  is readable by group or others on Unix (`chmod 600` it); Windows
  permissions are not checked.
- Nothing in this repository is configured to scan, or intended to be
  used against, any domain except the local fixture (`fixtures/`,
  `*.colonia.test` — not a real domain anyone owns) unless you have
  supplied your own scope token for a domain you are personally
  authorized to test.
- Colonia's proof-gathering is deliberately read-only: it never claims,
  registers, or modifies anything it finds (see
  `crates/colonia-prover/src/takeover_proof.rs` and
  `crates/colonia-validator/src/unauth_services.rs` for the explicit
  reasoning on takeovers and data-store probes).

If you find a vulnerability **in Colonia itself** (as opposed to a target
it scans), see [`SECURITY.md`](SECURITY.md). See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for how changes land.
