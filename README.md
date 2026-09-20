# Colonia

Colonia is a scope-checked recon → validate → prove → verify pipeline for
finding two specific, deterministic, evidence-backed classes of external
attack surface issue on domains you are authorized to test:

- **Exposed `.git` directories** — an unauthenticated `.git/HEAD` (and
  usually the rest of the repository) reachable over HTTP.
- **Subdomain takeovers** — a CNAME pointing at a de-provisioned
  third-party resource (a GitHub Pages site, an S3 bucket, ...) that an
  attacker could claim and serve content from, under your domain.

Every finding Colonia reports comes with **cryptographic, independently
verifiable proof** — not just "we think this is vulnerable." The pipeline
never claims or registers anything it finds; it only observes and proves.

## How it fits together

| Crate | Job |
|---|---|
| [`colonia-common`](crates/colonia-common) | Every type shared across the pipeline: `ScopeToken`/`assert_in_scope` (the one authorization primitive everything else is built on), `Finding`, `Candidate`, `SignedArtifact`, and the `DnsResolve` trait. See its `CONTRACT.md` for the full contract. |
| [`colonia-recon`](crates/colonia-recon) | Turns an authorized domain into scope-checked DNS facts: certificate-transparency enumeration, then CNAME-chain and A-record resolution. |
| [`colonia-validator`](crates/colonia-validator) | Turns recon output into confirmed `Candidate`s: a live takeover-fingerprint match, or a live exposed-`.git/HEAD` confirmation. |
| [`colonia-prover`](crates/colonia-prover) | Turns a confirmed `Candidate` into a signed, evidence-backed `SignedArtifact`: a bounded git-object walk, or a read-only takeover re-confirmation. |
| [`colonia-verify`](crates/colonia-verify) | An independent, minimal-dependency re-verifier for a `SignedArtifact` — built so a third party (a client's own security team) can audit the signing scheme without trusting this project's own say-so. |
| [`colonia-cli`](crates/colonia-cli) | The `colonia` binary: ties the above into one `colonia run`, plus `colonia keygen`/`colonia issue-scope` local dev tooling. |

`assert_in_scope` is called before **every** network-touching action,
everywhere in this workspace, with no way to opt out — see
`crates/colonia-common/src/scope.rs`'s module doc for the full rationale.

## Quickstart: the local fixture

Milestone 1 ships a local, deliberately-vulnerable, Docker-based fixture
(`fixtures/`) so the whole pipeline can be exercised safely, without
pointing it at anything on the real Internet.

```bash
# 1. Build everything once.
cargo build --workspace

# 2. Bring up the fixture (an exposed .git host on :8081, and a dangling
#    subdomain-takeover 404 host on :8082) and confirm it's healthy.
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
publishes its two services on non-standard host ports (8081/8082, not the
80/443 a real `colonia run --domain your-authorized-domain.com ...` targets
implicitly), and `/etc/hosts`-style local DNS has no way to express a CNAME
record — which the takeover check needs to see. `colonia-cli`'s own module
doc (`crates/colonia-cli/src/lib.rs`) and its end-to-end test's module doc
(`crates/colonia-cli/tests/e2e.rs`) explain this in full; that test *is*
the fixture-based, full pipeline walkthrough, run the same way in CI:

```bash
# Runs `colonia keygen` + `colonia issue-scope` for real, then calls the
# exact same `run_pipeline` function `colonia run` calls, against the
# real running fixture over real HTTP, then a real colonia-verify PASS
# check on every artifact produced.
COLONIA_CLI_E2E_TESTS=1 cargo test -p colonia-cli --test e2e -- --nocapture
```

Against a **real** authorized target (a domain you have documented,
written authorization to test, reachable on its normal ports), the
compiled binary needs nothing extra:

```bash
./target/debug/colonia issue-scope --domain your-authorized-domain.com \
  --days 1 --key ./keys/issuer.key --out ./scope.json
./target/debug/colonia run --domain your-authorized-domain.com \
  --scope-token ./scope.json --out ./out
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
- `colonia keygen` and `colonia issue-scope` are **local development
  tools only**, clearly marked as such in their own `--help` text. A
  real deployment's signing identity and scope-token issuance must be
  managed entirely outside this codebase, by a real, out-of-band,
  authorized process — not a one-line local CLI command.
- Nothing in this repository is configured to scan, or intended to be
  used against, any domain except the local Milestone 1 fixture
  (`fixtures/`, `*.colonia.test` — not a real domain anyone owns) unless
  you have supplied your own scope token for a domain you are personally
  authorized to test.
- Colonia's proof-gathering is deliberately read-only: it never claims,
  registers, or modifies anything it finds (see
  `crates/colonia-prover/src/takeover_proof.rs`'s module doc for the
  explicit reasoning on subdomain takeovers specifically).

If you find a vulnerability **in Colonia itself** (as opposed to a target
it scans), see [`SECURITY.md`](SECURITY.md). See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for how changes land.
