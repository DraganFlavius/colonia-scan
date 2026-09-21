# `colonia-common` contract

This is a plain-language description of every public type in `colonia-common`.
This crate holds every type shared across `colonia-recon`, `colonia-validator`,
`colonia-prover`, `colonia-verify`, and `colonia-cli`. If you're integrating
against one of these types and something here is unclear or wrong, that's a
bug in this document — fix it or flag it, don't just ask around.

## `scope` — authorization (read this one first)

This module is the single most important thing in the crate. Nothing in
Colonia is allowed to touch the network without going through it.

- **`ScopeToken`** — a signed, time-boxed permission slip: "the holder of
  `issuer_pubkey`'s private key authorizes scanning exactly these `domains`,
  between `issued_at` and `expires_at`." It's just a data shape on its own —
  anyone can construct the JSON for one — so it must never be trusted until
  its signature has been checked.
- **`ScopeToken::verify_signature()`** — checks the Ed25519 signature is
  valid for the token's `(domains, issued_at, expires_at)`. Uses "strict"
  verification, which additionally rejects weak keys and malleable
  signatures.
- **`ScopeToken::is_expired(now)`** — true once `now` reaches (not just
  passes) `expires_at`.
- **`ScopeToken::sign_new(...)`** — builds and signs a token. Meant for
  tests and local Milestone-1 tooling, not a production issuer.
- **`assert_in_scope(token, target_host)`** — **the central guard.** Call
  this immediately before any network action, every time, with no
  exceptions. It verifies the signature, checks expiry, and checks that
  `target_host` is covered by the token's domain list (exact match, or a
  strict subdomain of a `*.example.com` wildcard entry — the wildcard does
  *not* cover the apex `example.com` itself). Every network-touching helper
  anywhere in this workspace should take `&ScopeToken` as a mandatory (never
  `Option`al) first parameter, precisely so that skipping this check is a
  compile error, not a bug you find in production.
- **`ScopeError`** — why a scope check failed: bad signature, expired,
  malformed issuer key, or the target simply isn't authorized. It's a
  specific enum (not a generic error) so callers can react differently to
  each case.
- **`generate_dev_keypair()`** — makes a throwaway Ed25519 keypair for
  tests/local dev. Never use this for a real issuer key.

## `finding` — what was found

### `VulnClass` — architectural decision (read before adding a variant)

**Decision: keep `VulnClass` a flat, exhaustive Rust enum.** Do not migrate
to an open `{ category, check_id: &'static str }` shape for Milestone 2,
Milestone 3, or the foreseeable further growth.

**Why (a) wins over (b):**

| Property | Flat enum (chosen) | Open `{ category, check_id }` (rejected) |
|---|---|---|
| Forgetting a new class in prover / CLI | **Compile error** — exhaustiveness | Silent omission until a scan reports garbage |
| Adding a class | Deliberate PR that updates every match | Append a string; nothing forces a proof path |
| Wire format | Stable serde variant names | Free-form strings drift across crates |
| Category grouping | Can still be documented / sorted in docs | Built-in, but bought by losing exhaustiveness |

Colonia's authorization rule is already "make skipping a check a compile
error." `VulnClass` follows the same philosophy for *what was found*:
`colonia-prover` dispatches proof paths by variant, and `colonia-cli`
renders names by variant. The friction of updating those matches when a
class is added is intentional. An open `check_id` would let Mechanism N
ship a finding whose proof path was never written.

Milestone 2 and Milestone 3 add many variants; that is expected and
accepted. Group them with comments in the source (hygiene / known-path /
DNS-TLS-network / XSS-SSTI-version), not by collapsing them into a smaller
enum.

**Current variants:**

| Variant | Mechanism family |
|---|---|
| `SubdomainTakeover` | Milestone 1 takeover |
| `ExposedGit` | Milestone 1 exposed `.git` |
| `MissingSecurityHeaders` | Response hygiene |
| `InsecureCookie` | Response hygiene |
| `CorsMisconfiguration` | Response hygiene |
| `ClickjackingExposure` | Response hygiene |
| `OpenRedirect` | Response hygiene |
| `ExposedSecretFile` | Known-path exposure |
| `ExposedBackupFile` | Known-path exposure |
| `ExposedAdminPanel` | Known-path exposure |
| `ExposedApiDocumentation` | Known-path exposure |
| `DirectoryListingEnabled` | Known-path exposure |
| `WeakDnsHygiene` | DNS hygiene (missing SPF/DMARC, SPF `+all`, DMARC `p=none`) |
| `WeakTlsConfiguration` | Weak TLS protocol / certificate properties (not cipher suites) |
| `UnauthenticatedNetworkService` | Unauthenticated Redis/Mongo/etc. |
| `ReflectedXss` | Milestone 3 reflected XSS |
| `ServerSideTemplateInjection` | Milestone 3 SSTI (CWE-1336-class) |
| `VulnerableSoftwareVersion` | Milestone 3 version-banner / CVE match |

Adding a variant is a deliberate, reviewed change to this enum — not
something a caller can improvise with a string.

### Milestone 3 — no shared "marker probe" type in colonia-common

**Decision: do not add a shared marker-probe type to colonia-common.**

Reflected XSS and SSTI both inject a probe string and look for a response
signal, but their *marker shapes* and success criteria differ enough that
a shared abstraction in this crate would be forced and leaky:

| Concern | XSS | SSTI |
|---|---|---|
| Probe | HTML-hostile marker (e.g. tag/attr chars) | Safe arithmetic template marker only (e.g. `{{7*7}}`) |
| Success | Unescaped reflection in HTML body | Evaluated result (e.g. `49`), never literal |
| Constraint | Escaping vs raw echo | Template *source* interpolation vs parameterized render |
| Safety | Lab sink only | Colonia must never send exploit-like payloads |

That is why probe *markers* stay validator-internal and mechanism-specific
— the same reason `OPEN_REDIRECT_PARAM_NAMES` stayed out of colonia-common
in Milestone 2.

**Exception — shared injection-point *param names* (validator-internal):**
XSS and SSTI live in separate modules (`reflected_xss`, `ssti`), so a
hand-maintained copy of `q` / `search` / `name` / `message` / `comment` in
each file would drift. That list is defined **once** in
`colonia-validator`'s `injection_params::COMMON_INJECTION_PARAM_NAMES` and
imported by both modules. Markers stay separate; param names do not.

**XSS marker scope (first wave — deliberate):** the inert
`<colonia-xss-probe-{id}>` marker only confirms that raw `<` / `>` survive
unescaped in the response body. Attribute-context breakouts that escape
those characters but leave `"` / `'` unescaped (e.g. `value="{input}"`)
are **out of scope** for this first mechanism and are documented on
`colonia-validator::reflected_xss`. No attribute-context marker variant
is required by this contract wave.

### Milestone 3 — CVE matching uses existing Finding / Evidence

**Decision: do not hardcode any CVE database's request/response shape into
colonia-common.**

`Finding` + `Evidence` from Milestone 1 are already generic enough for a
version-banner / CVE match:

- `vuln_class = VulnerableSoftwareVersion`
- `evidence.raw_request` / `raw_response` — the exchange that showed the
  banner (optional but useful)
- `evidence.extra` — JSON bag for matched CVE ID(s), source database
  identity (NVD, vendor advisory, …), and the raw `Server:` (or other)
  banner string

No dedicated `CveMatch` / NVD-shaped types belong here. If a later
consumer genuinely needs a load-bearing typed field every crate must
depend on, promote that one field out of `extra` — do not invent a
parallel finding pipeline or vendor-specific wire types in this crate.

### Milestone 3 — version-banner data source (deliberate choice)

**Decision (checked against current docs, 2026-09-21): neither live OSV nor
live NVD is the right first-wave source for `Server:` infrastructure
banners. `colonia-validator::version_fingerprint` extracts the banner and
matches it against a small, explicitly labeled hardcoded table of real,
well-known CVEs (`source = "colonia-hardcoded-known-cves"`).**

| Candidate | Why it was considered | Why it was not used for this wave |
|---|---|---|
| **OSV.dev** (`https://api.osv.dev`) | Free, no API key, [docs state no rate limit](https://google.github.io/osv.dev/api/) today | Organized around **package ecosystems** (npm, PyPI, Go, crates.io, Maven, …). A `Server: Apache/2.4.49` / `nginx/1.18.0` banner is infrastructure product+version, not a package in those ecosystems. Forcing an OSV query would fake a fit. |
| **NVD CVE API 2.0** | CPE vendor/product/version **does** cover Apache/nginx/etc. | Without an API key: **5 requests / 30 s**; with a key: **50 / 30 s** ([NVD developers — Start Here](https://nvd.nist.gov/developers/start-here)). Unattended multi-host scans need a key, pacing, and local CPE mirroring to be honest — not a silent live call per host. |

**What this wave *does*:**

1. Extract `product` + `version` from the live `Server:` header (exact raw
   banner preserved in evidence).
2. Exact-equality lookup against a curated table of real CVE IDs (e.g.
   Apache `2.4.49` → `CVE-2021-41773`). Lookups are cached for the lifetime
   of one `colonia run` via `VersionLookupCache` so repeating banners do
   not re-walk the table (and so a future live backend can plug the same
   cache seam without per-host hammering).
3. Evidence always carries `banner`, `cve_ids`, `source`, and advisory URLs —
   never a vague "this version is old."

**Limitations (stated, not deferred silently):**

- The table is **not** a live vulnerability database. Absence of a finding
  does **not** mean the banner is safe — only that no curated row matched.
- Matching is **exact product-token + version string**, not CPE version
  ranges. A banner of `2.4.49` matches; `2.4.49-1ubuntu1` does not until a
  row (or a future range engine) says so.
- HTML/JS asset paths (outdated front-end libraries) are a natural
  **future** extension and a much better OSV fit; not implemented here.
- A later wave may add optional NVD/OSV backends behind the same evidence
  shape (`source` field already distinguishes them). That must not land as
  an unbounded unauthenticated NVD scrape.

### Other finding types

- **`Severity`** — `Low` / `Medium` / `High` / `Critical`, ordered so
  findings sort by how bad they are.
- **`Finding`** — one discovered issue: a stable `id`, the exact `target`
  host, its `vuln_class` and `severity`, when it was `discovered_at`, and its
  `evidence`. The `id` is generated once and stays the same as the finding
  moves through recon → validate → prove → verify.
- **`Evidence`** — the raw material behind a finding: an optional
  `raw_request` / `raw_response` pair, plus an open-ended `extra` JSON blob
  for anything vuln-class-specific that doesn't deserve its own field yet
  (matched fingerprint markers, missing header names, reflected Origin,
  SPF/DMARC TXT bodies, CVE IDs + banner + source database, etc.).
- **`VulnClass::name()`** / **`VulnClass::mechanism_family()`** — stable
  summary strings; both matches stay exhaustive so a new variant cannot
  ship without a display name and family bucket.
## `recon_contract` — how DNS facts get in

- **`ReconResult`** — what recon learned about one host: its `cname_chain`
  (ordered outward from the queried host) and its `a_records`.
- **`DnsResolve`** — the trait recon implementations satisfy:
  `resolve_cname`, `resolve_a`, and `resolve_txt`, all `async`.
  - No CNAME / no A / no TXT → `Ok(None)` / `Ok(vec![])`, not an error.
  - Implementations must not do their own scope checking — that's the
    caller's job, before ever calling into this trait with an untrusted
    name.
  - Marked `#[async_trait]` (not plain `async fn`) so it's usable as
    `Box<dyn DnsResolve>` — `colonia-recon`'s `Recon` struct depends on
    injecting either a real resolver or `FakeDnsResolve` behind one
    trait-object field.
  - **`resolve_txt(name)`** returns one `String` per TXT RDATA (character-
    strings inside a single TXT RR are concatenated). Milestone 2 DNS
    hygiene (SPF/DMARC) uses this seam; there is **no** Docker DNS fixture —
    tests configure canned TXT via `FakeDnsResolve`.
- **`FakeDnsResolve`** *(behind the `test-support` feature)* — a
  fill-in-the-blanks fake resolver for tests. Configure it with
  `.with_cname(...)` / `.with_a_records(...)` / `.with_txt(...)`.

## `validator_contract` — how a hit becomes a candidate

### Existing shapes are enough for Milestone 2 and 3 (no new Candidate types)

**Do not add parallel `Candidate` / `Finding` / `Confidence` types for the
new mechanisms.** The Milestone 1 shapes are already generic enough:

- `Finding.vuln_class` identifies *which* issue (now including all M2 and
  M3 classes above).
- `Finding.evidence.raw_request` / `raw_response` carry HTTP (or other)
  transcripts when useful.
- `Finding.evidence.extra` carries mechanism-specific structured detail
  (matched `PathFingerprint` markers, missing header lists, CORS Origin,
  TXT bodies, Redis/Mongo probe results, CVE IDs + source DB + raw banner,
  …) without a new top-level type per mechanism.
- `Candidate { finding_draft, confidence }` and `Confidence::{Confirmed,
  NeedsProof}` already cover both "validator matched a fingerprint
  precisely" and "plausible but needs live proof."

If a later milestone discovers a load-bearing field that every consumer
must depend on, promote it out of `extra` into a real typed field — do
not invent a second candidate pipeline.

### Fingerprints

- **`Candidate`** — a draft `Finding` plus a `Confidence` level, produced by
  the validator before any proof exists.
- **`Confidence`** — `Confirmed` (the validator itself is sure — e.g. an
  exact fingerprint match) or `NeedsProof` (plausible, but the prover needs
  to produce live evidence before this is reportable).
- **`TakeoverFingerprint`** — one entry in a takeover-fingerprint database:
  "if the CNAME ends in `cname_suffix` and the response looks like
  `body_signature` (and optionally matches `http_status`), it's
  `service_name`'s de-provisioned page." All fields are `'static` because
  these are compiled-in constants, not runtime data. **Mechanism: subdomain
  takeover only.**
- **`PathFingerprint`** — one entry in a known-path fingerprint database:
  "if `GET path` returns a body containing `body_signature` (and every
  `extra_body_signatures` marker, and optionally matching `http_status`
  and/or `body_magic`), it's `service_name` exposed there."
  - **`vuln_class`** / **`severity`** are stated on the entry at construction
    time. There is no runtime `service_name` → class map and no silent
    default remap.
  - **`body_signature`** is a stable product marker (title, version-string
    *format*, login field names), never a request-varying CSRF/session
    token.
  - **`extra_body_signatures`** is deliberate: requiring multiple stable
    markers is stricter than a single substring and is the preferred
    Mechanism 2 design (keep it; do not collapse back to one marker).
    Entries must not repeat `body_signature` in the extras array.
  - **`body_magic`** (optional raw bytes) is for binary formats. ZIP
    exposures must match `ZIP_LOCAL_FILE_HEADER_MAGIC` (`PK\x03\x04`), not
    the printable substring `"PK"`.
  - **`.matches_bytes(body)`** / **`.matches_body(body)`** are the checks
    scanners and tests must use (`matches_body` delegates to
    `matches_bytes`).
  - **Scope: Mechanism 2 (known-path exposure) only.** Do not reuse this
    type for response hygiene, DNS hygiene, TLS, or unauthenticated
    network services — those mechanisms have different evidence shapes and
    must not be forced through a path/body-signature model.
  - The table that *uses* this type (`DEFAULT_PATH_FINGERPRINTS` in
    `colonia-validator`) is populated incrementally by Mechanism 2
    prompts; this contract defines the type, not the full table.
  - **Deliberate omission — editor swap files (`index.html~`, `*~`):**
    not seeded in `DEFAULT_PATH_FINGERPRINTS`. A signature of bare
    `<html` / `</html>` false-positives on SPA catch-all shells that return
    the same HTML for every unmatched path. A differential control-path
    check (fetch a definitely-nonexistent baseline and require the swap
    path to differ) is not yet in the Mechanism 2 checker; omit until one
    exists. This is an intentional gap, not an oversight.

## `proof` — how a candidate gets proven

- **`Proof`** — the trait any proof mechanism implements: `kind()` (a
  stable tag like `"http-replay"`), `evidence_bytes()` (the exact bytes that
  get hashed and signed — must be deterministic for the same value), and
  `describe()` (a human-readable summary, not part of the signed data).
  This trait is intentionally left open: a second implementation,
  `EvmForkProof`, is planned for a later milestone and deliberately isn't
  stubbed out here yet.
- **`HttpReplayProof`** — proves a finding by replaying the literal HTTP
  request/response that demonstrated it (e.g. `GET /.git/HEAD` returning a
  real ref). Milestone 2 HTTP-shaped mechanisms (response hygiene, known
  paths) reuse this.
- **`RawExchangeProof`** — the second real `Proof` implementation for
  non-HTTP exchanges (DNS TXT, TLS handshake observation, raw TCP service
  probes). Evidence is **length-prefixed** opaque bytes:
  `u32_le(request_len) || request || u32_le(response_len) || response` —
  not a NUL delimiter, because DER / BSON / RESP legitimately embed
  `0x00`. Kind is `"raw-exchange"`. Deliberately minimal: no protocol
  enum beyond what those classes need today. `colonia-verify --replay`
  refuses this kind cleanly (HTTP GET replay does not apply).

## `artifact` — the final, portable output

- **`SignedArtifact`** — a `Finding` + a proof's evidence + a SHA-256 hash
  of that evidence + an Ed25519 signature over the hash + the signer's
  public key, all bundled into one JSON-serializable value.
  `SignedArtifact::sign(finding, &proof, &signing_key)` builds one;
  `.verify()` re-derives the hash and checks the signature.
  `.to_json()` / `.from_json()` handle serialization; deserializing does
  **not** imply the result is authentic — always call `.verify()` first.
- **`ArtifactError`** — why `.verify()` failed: the stored hash doesn't
  match the stored evidence (tampering/corruption), the signature itself is
  invalid, the signer's public key bytes are malformed, or a JSON
  (de)serialization error occurred.

### `.verify()` alone is *not* enough to trust a persisted artifact — read this before using one in `colonia-verify`

`SignedArtifact.signature` is computed over `evidence_sha256` **only** — 32
bytes, not `finding`, not `proof_kind`, not `signer_pubkey`. So `.verify()`
proves exactly two things: `evidence_sha256 == SHA256(proof_evidence)`, and
that hash was really signed by `signer_pubkey`. It proves **nothing** about
`finding` — swap `finding.severity`, `finding.target`, or any other
`finding` field in a `SignedArtifact` and `.verify()` still returns `Ok(())`,
unchanged, because none of `finding` ever entered that signature.

This is exactly why `colonia-prover` writes a **second, detached** signature
alongside every artifact it persists:

- `artifact-{finding_id}.json` — the `SignedArtifact`, as above.
- `artifact-{finding_id}.sig` — a hex-encoded Ed25519 signature over the
  **entire raw byte content of the `.json` file**, by the same signing key.
  This one *does* cover `finding` (and everything else in the document),
  precisely because it signs the whole file rather than one field inside it.

The two signatures are **not redundant** — they cover disjoint things:

| Signature | Covers | Catches tampering with |
|---|---|---|
| `SignedArtifact.signature` (`.verify()`) | `evidence_sha256` only | `proof_evidence` (via the hash re-check) |
| `colonia-prover`'s detached `.sig` file | the whole JSON document, as bytes | `finding`, `proof_kind`, `signer_pubkey`, and `proof_evidence`/`evidence_sha256` |

**Rule for anything that consumes a persisted artifact, `colonia-verify`
included: whenever both the `.json` and `.sig` file are available, check
both — `.verify()` alone is insufficient to trust `finding`'s contents.**
`colonia-prover`'s `read_and_verify_artifact_files` is the reference
implementation of "check both correctly"; call it directly or mirror its
logic exactly rather than re-deriving this from first principles. Calling
only `.verify()` on a persisted artifact is a real gap, not a stylistic
choice — there is a passing test in `colonia-prover`
(`internal_verify_alone_does_not_catch_tampering_with_finding_metadata`)
that demonstrates a tampered `finding` passing `.verify()` and failing the
detached-signature check, specifically so this can't be discovered the hard
way later.

## Things this crate deliberately does *not* do

- It does not perform any network I/O itself.
- It does not implement `EvmForkProof` — that's future work, not an
  oversight.
- It does not implement a real `DnsResolve` (that's `colonia-recon`'s job;
  `resolve_txt` included).
- It does not populate `DEFAULT_PATH_FINGERPRINTS` — that table lives in
  `colonia-validator` and grows with Mechanism 2's checker prompts.
- It does not invent new Candidate/Finding/Confidence types for Milestone 2
  or 3 — the existing shapes already carry every new `VulnClass`.
- It does not define a shared XSS/SSTI *marker-probe* type — markers stay
  validator-internal and mechanism-specific. The common injection-point
  *param-name* list lives once in `colonia-validator::injection_params`.
- It does not hardcode any CVE database HTTP/API shape — version-banner
  matches use `VulnerableSoftwareVersion` + `evidence.extra`. The first-wave
  matcher lives in `colonia-validator::version_fingerprint` as a curated
  exact-row table (`colonia-hardcoded-known-cves`), not a live OSV/NVD client
  — see "Milestone 3 — version-banner data source" above.
