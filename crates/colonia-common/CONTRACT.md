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
  anywhere in this workspace should take `&ScopeToken` as its first,
  non-optional parameter, precisely so that skipping this check is a
  compile error, not a bug you find in production.
- **`ScopeError`** — why a scope check failed: bad signature, expired,
  malformed issuer key, or the target simply isn't authorized. It's a
  specific enum (not a generic error) so callers can react differently to
  each case.
- **`generate_dev_keypair()`** — makes a throwaway Ed25519 keypair for
  tests/local dev. Never use this for a real issuer key.

## `finding` — what was found

- **`VulnClass`** — the kind of vulnerability: `SubdomainTakeover` or
  `ExposedGit`. A closed list on purpose; adding a new class is a deliberate
  code change, not something a caller can improvise with a string.
- **`Severity`** — `Low` / `Medium` / `High` / `Critical`, ordered so
  findings sort by how bad they are.
- **`Finding`** — one discovered issue: a stable `id`, the exact `target`
  host, its `vuln_class` and `severity`, when it was `discovered_at`, and its
  `evidence`. The `id` is generated once and stays the same as the finding
  moves through recon → validate → prove → verify.
- **`Evidence`** — the raw material behind a finding: an optional
  `raw_request` / `raw_response` pair, plus an open-ended `extra` JSON blob
  for anything vuln-class-specific that doesn't deserve its own field yet.

## `recon_contract` — how DNS facts get in

- **`ReconResult`** — what recon learned about one host: its `cname_chain`
  (ordered outward from the queried host) and its `a_records`.
- **`DnsResolve`** — the trait recon implementations satisfy:
  `resolve_cname` and `resolve_a`, both `async`. A "no CNAME" or "no A
  records" answer is `Ok(None)` / `Ok(vec![])`, not an error. Implementations
  must not do their own scope checking — that's the caller's job, before
  ever calling into this trait with an untrusted host. Marked `#[async_trait]`
  (not plain `async fn`) so it's usable as `Box<dyn DnsResolve>` —
  `colonia-recon`'s `Recon` struct depends on being able to inject either a
  real resolver or `FakeDnsResolve` behind one trait-object field.
- **`FakeDnsResolve`** *(behind the `test-support` feature)* — a
  fill-in-the-blanks fake resolver for tests, so every crate's test suite
  doesn't need to write its own slightly-different one. Configure it with
  `.with_cname(...)` / `.with_a_records(...)`.

## `validator_contract` — how a hit becomes a candidate

- **`Candidate`** — a draft `Finding` plus a `Confidence` level, produced by
  the validator before any proof exists.
- **`Confidence`** — `Confirmed` (the validator itself is sure — e.g. an
  exact fingerprint match) or `NeedsProof` (plausible, but the prover needs
  to produce live evidence before this is reportable).
- **`TakeoverFingerprint`** — one entry in a takeover-fingerprint database:
  "if the CNAME ends in `cname_suffix` and the response looks like
  `body_signature` (and optionally matches `http_status`), it's
  `service_name`'s de-provisioned page." All fields are `'static` because
  these are compiled-in constants, not runtime data.
- **`PathFingerprint`** — one entry in a known-path fingerprint database:
  "if `GET path` returns a body containing `body_signature` (and every
  `extra_body_signatures` marker, and optionally matching `http_status`),
  it's `service_name` exposed there." `body_signature` is a stable product
  marker (title, version-string format, login field names), never a
  request-varying CSRF/session token. `.matches_body(body)` is the
  substring check scanners and tests must use.

## `proof` — how a candidate gets proven

- **`Proof`** — the trait any proof mechanism implements: `kind()` (a
  stable tag like `"http-replay"`), `evidence_bytes()` (the exact bytes that
  get hashed and signed — must be deterministic for the same value), and
  `describe()` (a human-readable summary, not part of the signed data).
  This trait is intentionally left open: a second implementation,
  `EvmForkProof`, is planned for a later milestone and deliberately isn't
  stubbed out here yet.
- **`HttpReplayProof`** — the only `Proof` implementation right now: proves
  a finding by replaying the literal HTTP request/response that
  demonstrated it (e.g. `GET /.git/HEAD` returning a real ref).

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
- It does not implement a real `DnsResolve` (that's `colonia-recon`'s job).
