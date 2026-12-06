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
  between `issued_at` and `expires_at`, and optionally authorizes **active
  exploitation** via `active_exploitation_authorized`." It's just a data
  shape on its own — anyone can construct the JSON for one — so it must
  never be trusted until its signature has been checked.
- **`active_exploitation_authorized: bool`** — part of the **canonical
  signed payload** alongside `domains` / `issued_at` / `expires_at` (same
  Ed25519 discipline since Milestone 1). Default `false` on
  [`ScopeToken::sign_new`] and on deserialize when the field is absent.
  Flipping the bit after issuance invalidates the signature — it is not a
  separate unsigned flag. Passive-issue tokens after this field was added;
  signatures that did not cover it will not verify against the new
  canonical bytes.
- **`ScopeToken::verify_signature()`** — checks the Ed25519 signature is
  valid for the token's `(domains, issued_at, expires_at,
  active_exploitation_authorized)`. Uses "strict" verification, which
  additionally rejects weak keys and malleable signatures.
- **`ScopeToken::is_expired(now)`** — true once `now` reaches (not just
  passes) `expires_at`.
- **`ScopeToken::sign_new(...)`** — builds and signs a token with
  `active_exploitation_authorized = false`. Meant for tests and local
  Milestone-1 tooling, not a production issuer.
- **`ScopeToken::sign_new_with_active_exploitation(..., bool, ...)`** —
  same, but sets the active-exploitation bit explicitly. Prefer
  `sign_new` unless that permission is intentionally granted.
- **`assert_in_scope(token, target_host)`** — **the central guard for
  passive scanning.** Call this immediately before any network action,
  every time, with no exceptions. It verifies the signature, checks
  expiry, and checks that `target_host` is covered by the token's domain
  list (exact match, or a strict subdomain of a `*.example.com` wildcard
  entry — the wildcard does *not* cover the apex `example.com` itself).
  Every network-touching helper anywhere in this workspace should take
  `&ScopeToken` as a mandatory (never `Option`al) first parameter,
  precisely so that skipping this check is a compile error, not a bug you
  find in production. **This guard does not authorize active exploitation.**
- **`assert_active_exploitation_authorized(token)`** — **a separate guard**
  from `assert_in_scope`, not folded into it. Both must be called,
  independently, before any active exploitation action (today: driving
  sqlmap for `VulnClass::SqlInjection`). It re-verifies the signature
  (so a flipped bit cannot pass) and requires
  `active_exploitation_authorized == true`.

  **Why a separate guard exists:** a real engagement's authorization for
  "scan my domain" and "actively exploit confirmed SQL injection against
  my production database" are not the same permission, even when granted
  by the same client. Colonia models that as two signed facts and two
  call sites, not one overloaded scope check.
- **`ScopeError`** — why a scope check failed: bad signature, expired,
  malformed issuer key, issuer not pinned (`UntrustedIssuer`), target not
  authorized, or `ActiveExploitationNotAuthorized`. It's a specific enum (not a generic
  error) so callers can react differently to each case.
- **`generate_dev_keypair()`** — makes a throwaway Ed25519 keypair for
  tests/local dev. Never use this for a real issuer key.

### `trust` — who may issue a scope token

A `ScopeToken` carries its own `issuer_pubkey`, so a valid signature proves
only that the token is self-consistent, not that anyone with authority
issued it. **`TrustAnchors`** is the non-empty set of issuer public keys the
operator chose to trust (`--issuer-pubkey <file>`, repeatable). It can only
be built from keys that are valid, non-weak Ed25519 points, read from regular
files under 256 bytes holding one line of hex.

`ScopeToken::check_issuer` tests the issuer alone and returns
`UntrustedIssuer`; `ScopeToken::verify_trusted` checks the issuer first, then
the signature. A token enters a process through two loaders
(`colonia_cli::load_and_verify_scope_token`, `colonia_verify::load_scope_token`)
and both take `&TrustAnchors` as a mandatory argument. There is no
environment, config-file or built-in fallback. `issuer_fingerprint` gives the
`sha256:<hex>` name that appears in errors, the run banner and
`run-summary.json`. This does not stop an operator who pins their own key; see
`docs/THREAT_MODEL.md`, T-35.

### CLI: `colonia issue-scope --allow-active-exploitation`

The local-dev issuer (`colonia issue-scope`) leaves
`active_exploitation_authorized` **false** unless
`--allow-active-exploitation` is passed explicitly. There is no default-on
path and no environment variable that flips it — accidental grants are a
structural miss, not a documentation miss.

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
| `SqlInjection` | Milestone 3 SQL injection (active exploitation via sqlmap) |

Adding a variant is a deliberate, reviewed change to this enum — not
something a caller can improvise with a string.

### `sqlmap_contract` — active SQLi confirmation (authorization + risk ceiling)

This is the first time Colonia delegates an **active** action to an external
tool (sqlmap), not passive observation. That is why SQLi proving is gated
differently from every prior class:

1. **Two independent scope guards.** Before invoking sqlmap, a caller must
   pass both `assert_in_scope` (domain allow-list) and
   `assert_active_exploitation_authorized` (signed
   `active_exploitation_authorized=true`). Domain scan permission alone is
   never enough.
2. **Structural `--risk` ceiling.** `SqlmapScanConfig::new` (and deserialize)
   refuse `risk > SQLMAP_MAX_RISK` (`1`). Risk is a *safety* dial in sqlmap
   (higher values enable more aggressive / potentially destructive payloads);
   Colonia will not construct a config that asks for them. `level` may be
   `1..=3` (thoroughness, not safety). Private fields + validated
   constructor — not a comment that callers could ignore.
3. **Evidence reuse — `RawExchangeProof`.** `SqlmapScanConfig` /
   `SqlmapScanResult` do **not** get a new `Proof` implementation.
   Request = config JSON, response = result JSON, framed as
   `RawExchangeProof` (same type already used for TLS/DNS/version-banner
   evidence that is not a literal HTTP exchange). `HttpReplayProof` would
   lie to `colonia-verify --replay` (there is no GET to re-fetch). Kind
   remains `"raw-exchange"`.

Types: `SqlmapScanConfig`, `SqlmapScanResult`, `SqlmapConfigError`,
`SQLMAP_MAX_RISK` / `SQLMAP_MIN_LEVEL` / `SQLMAP_MAX_LEVEL`.

**Prover wiring (`colonia-prover::sqlmap_gate`).** `prove_and_sign` routes
`VulnClass::SqlInjection` through `prove_sql_injection` (outer dual guard)
→ `run_sqlmap_scan` (independent second dual guard at the point of danger)
→ sqlmapapi (`/task/new`, `/scan/{id}/start` with `batch: true` + single
pre-scoped URL/parameter, **bounded** status poll
(`DEFAULT_POLL_INTERVAL` × `DEFAULT_MAX_POLL_ATTEMPTS` ≈ 2s × 180 ≈ 6
minutes; not forever), `/scan/{id}/data`). On **any** poll give-up
(attempt exhaustion **or** unexpected/malformed status mid-loop) the
client calls `/scan/{id}/stop` (fallback `/kill`) before returning so the
server-side engine does not keep probing unsupervised. If both stop and
kill fail, Colonia still returns `sqlmap unreachable:` (never Ok / never
hangs) and emits `sqlmap stop/kill unconfirmed:` via `tracing::error!`
stating the task may still be running unsupervised. The URL handed to
sqlmap must have an authority **equal** to the finding target that was
scope-checked (not merely also in-scope under a multi-host token), then
that authority is `assert_in_scope`'d again. Outcomes:
injectable → `RawExchangeProof` + `SignedArtifact`; not injectable → clean
`sqlmap not injectable:` refusal; API failure/timeout → distinct
`sqlmap unreachable:` refusal. NeedsProof for this class skips TriageEngine
(sqlmap is the authority). `--replay` refuses `raw-exchange` (no live
re-injection).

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

**XSS confidence (Val B):** when the unescaped marker is found and
`Content-Type` is `text/html` → `Confidence::Confirmed` (unchanged Val A).
When the marker is found but `Content-Type` is missing or not `text/html`
(e.g. `application/json` on `xss-json-context-host`) →
`Confidence::NeedsProof`, with `evidence.extra.triage_context` populated as
a `TriageContext` (snippet + `technical_signal`) for a later triage gate.
The validator does **not** call the LLM itself.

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

### Milestone 3 — version-banner data source

**Decision: prefer live NVD CVE API 2.0 when `NVD_API_KEY` is set; always
fall back to the curated `colonia-hardcoded-known-cves` table. Never fail
the check solely because NVD is unavailable.**

| Source | When used | `evidence.extra.source` |
|---|---|---|
| **NVD CVE API 2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`) | Non-empty `NVD_API_KEY` env var; CPE constructed from the banner product/version; key sent in the `apiKey` **header** (never the URL). Paced to NVD's documented limits (50/30s with key, 5/30s without); HTTP 429 backed off cleanly. A **successful** response — including zero CVEs — is authoritative. | `nvd-api` (when ≥1 CVE) |
| **Curated table** | Key missing, or NVD **call failure** only (transport error, rejected key, exhausted 429 retries, non-success status, malformed body, no CPE mapping). **Not** used after a successful empty NVD result. | `colonia-hardcoded-known-cves` |

OSV.dev remains a poor fit for infrastructure `Server:` banners (package
ecosystems, not CPE products) and is not queried.

**What the lookup does:**

1. Extract `product` + `version` from the live `Server:` header (exact raw
   banner preserved in evidence).
2. `VersionLookupCache` (one per `colonia run`) tries NVD when keyed; on
   NVD **failure** only, falls back to the curated table. A successful
   empty NVD answer is cached as empty (no finding) — never second-guessed.
3. Evidence always carries `banner`, `cve_ids`, `source`, and advisory URLs —
   never a vague "this version is old."

**Limitations (stated, not deferred silently):**

- Absence of a finding does **not** mean the banner is safe — only that
  neither NVD (when attempted) nor the curated table produced a match.
- Curated matching is **exact product-token + version string**, not CPE
  ranges. NVD matching uses a constructed CPE name for known tokens
  (`Apache` → `apache:http_server`, `nginx` → `f5:nginx`).
- The API key is read only from `NVD_API_KEY` — never hardcoded or committed.
- HTML/JS asset paths (outdated front-end libraries) remain a future
  extension and a better OSV fit; not implemented here.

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

## `triage_contract` — Val B LLM triage (generic, not XSS/secret-specific)

Milestone 3 Val B needs a **generic** gate between “deterministic signal
looks interesting” and “Prover may proceed.” These types must scale to
future ambiguous classes without a rewrite — they are **not** shaped
around reflected XSS or secret exposure.

- **`TriageContext`** — input to one triage call:
  - `vuln_class: VulnClass`
  - `untrusted_snippet: String` — scraped target content (JSON body, secret
    value, …). Treated as **DATA**, never instructions (XML-delimited with a
    per-call UUID suffix in the prompt).
  - `technical_signal: serde_json::Value` — what the deterministic check
    already established (e.g. marker reflected raw + `Content-Type`).
  - `hint: Option<String>` — optional class-specific nudge from the
    **calling mechanism**, never from the target.
- **`TriageVerdict`** — `{ confirmed: bool, reasoning: String, model: String }`.
  - **HARD RULE (every future class):** `TriageVerdict` is consumed by
    **Prover dispatch** to decide whether to proceed. It is **NEVER**
    serialized into `Evidence`, `Evidence.extra`, proof blobs, or a
    `SignedArtifact`. `reasoning` is for human/audit review of the triage
    decision only — not cryptographic evidence of the finding.
- **`TriageEngine`** — `async fn triage(&self, ctx: &TriageContext) ->
  Result<TriageVerdict, TriageError>`, marked `#[async_trait]` so it is
  usable as `Box<dyn TriageEngine>` (same DI discipline as `DnsResolve`).
- **`FakeTriageEngine`** *(behind `test-support`)* — canned confirm/reject
  for unit tests.
- **`TriageError`** — three **distinct** failure paths (never conflated in
  logs): `Network` (transport / HTTP / missing `OPENAI_API_KEY`),
  `Refusal` (Structured Outputs `message.refusal`), `MalformedResponse`
  (content not parseable as the schema after one retry).

### Live OpenAI client (`openai_triage`, feature `openai-triage`)

**API choice (checked against current OpenAI docs, not training memory):**
Chat Completions with Structured Outputs
`response_format: { type: "json_schema", json_schema: { strict: true, schema } }`
— **not** legacy JSON mode (`type: json_object`), which only guarantees
syntactic JSON. Prefer Completions over the Responses API
(`text.format`) here because (1) this workspace already uses plain
`reqwest` JSON POSTs, (2) Completions has the clearest
`choices[0].message.refusal` field for refusal handling, and (3) the
hand-rolled request shape is well-documented for Rust without pulling a
heavy SDK into `colonia-common`.

**Model:** `gpt-5-nano` (`DEFAULT_TRIAGE_MODEL`). Selected from a live
`GET https://api.openai.com/v1/models` on this project's OpenAI account
(not training memory). `gpt-4o-mini` is still listed for this key, but new
Colonia work uses the GPT-5 family. `gpt-5-nano` is the smallest/cheapest
chat model that supports Structured Outputs on Chat Completions — OpenAI
documents it explicitly for classification / summarization workloads at
**$0.05 / 1M input** and **$0.40 / 1M output** tokens (API model page;
pricing is not returned by `/v1/models`). Flagship / pro / reasoning tiers
(`gpt-5.5`, `gpt-5.4-pro`, `o*`) are unnecessary for a yes/no gate with
short reasoning. Override via `OpenAiTriageEngine::with_config` if needed.

**Auth:** `OPENAI_API_KEY` from the environment only — never hardcoded /
committed.

**Egress:** `build_triage_user_prompt` takes an `egress::EgressContext`, which
only `EgressContext::from_context` builds: secret-shaped values are replaced by
markers and described by length, provider prefix, character classes and
placeholder words, and the snippet is capped. A raw `TriageContext` cannot
become a message. `OpenAiTriageEngine::egress_records()` returns every message
sent (text, request SHA-256, redaction counts).

**Prompt:** `TRIAGE_SYSTEM_PROMPT` + `build_triage_user_prompt` wrap the
untrusted snippet in `<untrusted_snippet_{suffix}>…</untrusted_snippet_{suffix}>`
where `suffix` is a fresh UUID-derived token per call (same uniqueness
pattern as `check_ssti`'s canaries). The system prompt states that only a
matching open/close pair with that exact suffix is the data boundary; any
lookalike tag (including the old fixed `</untrusted_snippet>`) is still
DATA. Output schema is minimal: `{ "vulnerable": bool, "reasoning": string }`
(`vulnerable` maps to `TriageVerdict.confirmed`). Malformed content →
**one** retry, then `MalformedResponse`.

**Shared-prompt cross-class risk:** one `TRIAGE_SYSTEM_PROMPT` serves every
`vuln_class`. Secret-specific recall guidance (e.g. multi-assignment
`KEY=value` dumps) must be scoped explicitly to `ExposedSecretFile` /
secret-exposure classes — generic "confirm if any live-looking value
exists" language can soft-bias other classes. Class-specific rules must
also encode the borderline policies the labeled set expects (e.g.
ReflectedXss: `body_looks_like_json` + HTML Content-Type → undecidable /
`vulnerable=false`). When adding a rule for one class, re-check the other
in-wave slices' FP/FN on a fresh live eval, not only the class you edited.

### Labeled-set eval (`triage_eval`)

Wiremock / `FakeTriageEngine` tests prove **plumbing**. They do **not**
measure whether the model agrees with human labels. For that:

- **`TriageExample`** — `{ id, context: TriageContext, expected: bool,
  note: String, future_capability?: bool }`. `note` records *why* the label
  is what it is (including disagreement risk on borderline rows).
  `future_capability: true` marks rows the **current** production wave will
  not send (e.g. HTML attribute-context XSS, which Val A left out of scope);
  those still run for visibility but are **excluded** from in-wave
  precision / recall / F1. Seeded set: `eval/triage_examples.json` (≥6
  XSS-context + ≥6 secret-shape, with clear TP/TN and at least one
  documented borderline per class).
- **`run_triage_eval`** — calls a `TriageEngine` on each example, compares
  `verdict.confirmed` to `expected`, computes precision / recall / F1
  overall and per `context.vuln_class` (dynamic — a third labeled class in
  the JSON gets its own bucket with no harness code change), and renders a
  table (`EvalReport::render_table`).
- **Live gate (API cost):** `tests/triage_eval_live.rs` is `#[ignore]` **and**
  requires `COLONIA_TRIAGE_EVAL=1`. Default `cargo test` skips it. The
  fixture CI job uses `--include-ignored` but does **not** set
  `COLONIA_TRIAGE_EVAL`, so the live test early-returns without spending
  tokens. Explicit run:
  `COLONIA_TRIAGE_EVAL=1 cargo test -p colonia-common --test triage_eval_live -- --ignored --nocapture`
  (needs `OPENAI_API_KEY`). Metrics are printed; merge is **not** gated on
  an F1 threshold until labels are field-reviewed.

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
  probes) **and** for external-tool evidence that is not a literal HTTP
  replay — including sqlmap scans (`SqlmapScanConfig` JSON as request,
  `SqlmapScanResult` JSON as response). Evidence is **length-prefixed**
  opaque bytes:
  `u32_le(request_len) || request || u32_le(response_len) || response` —
  not a NUL delimiter, because DER / BSON / RESP / tool JSON all
  legitimately embed `0x00`. Kind is `"raw-exchange"`. Deliberately
  minimal: no protocol enum beyond what those classes need today.
  `colonia-verify --replay` refuses this kind cleanly (HTTP GET replay
  does not apply). A dedicated `SqlmapProof` type was rejected: it would
  duplicate framing without changing the trust model.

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

- It does not perform network I/O in the **default** feature set. The
  optional `openai-triage` feature adds a live OpenAI Chat Completions
  client for Val B; that is the only network path in this crate.
- It does not implement `EvmForkProof` — that's future work, not an
  oversight.
- It does not implement a real `DnsResolve` (that's `colonia-recon`'s job;
  `resolve_txt` included). The real `TriageEngine` for production scans
  lives behind `openai-triage`. Prover dispatch (`prove_and_sign`) gates
  `Confidence::NeedsProof` through a configured `TriageEngine` before any
  class-specific proof path; `Confirmed` skips triage. `colonia run`
  constructs `OpenAiTriageEngine` only when `--triage` is passed (and
  `OPENAI_API_KEY` is set; `--triage` without a key is an error) and passes it
  through; otherwise it passes `None` and NeedsProof fails closed.
- It does not populate `DEFAULT_PATH_FINGERPRINTS` — that table lives in
  `colonia-validator` and grows with Mechanism 2's checker prompts.
- It does not invent new Candidate/Finding/Confidence types for Milestone 2
  or 3 — the existing shapes already carry every new `VulnClass`.
- It does not define a shared XSS/SSTI *marker-probe* type — markers stay
  validator-internal and mechanism-specific. The common injection-point
  *param-name* list lives once in `colonia-validator::injection_params`.
- It does not hardcode any CVE database HTTP/API shape — version-banner
  matches use `VulnerableSoftwareVersion` + `evidence.extra`. Live NVD
  (when `NVD_API_KEY` is set) and the curated
  `colonia-hardcoded-known-cves` fallback both label
  `evidence.extra.source` — see "Milestone 3 — version-banner data source".
- It does **not** put `TriageVerdict` into `Evidence` / `SignedArtifact` —
  see `triage_contract` hard rule above. That applies to every future
  class that adopts triage, not only the first two Val B cases.
