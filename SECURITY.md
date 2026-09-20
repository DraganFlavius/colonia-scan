# Security Policy

This policy covers vulnerabilities **in colonia itself** — its code,
dependencies, CI/CD pipeline, or infrastructure. It is deliberately
separate from, and does not change, colonia's own scope and authorization
rules for scanning *targets* (see `fixtures/README.md` and the
`colonia-common` `ScopeToken`/`assert_in_scope` contract): those govern
what colonia is allowed to scan; this document governs how to report a
problem with colonia the software project.

## Reporting a vulnerability

If you find a security issue in colonia — a memory-safety bug, a logic
flaw that lets scope/authorization checks be bypassed, a vulnerable
dependency not yet caught by our CI (`cargo audit` / `cargo deny`), a
credential or secret committed to the repo, or a CI/CD pipeline weakness —
please report it privately rather than opening a public GitHub issue.

- **Preferred:** open a
  [GitHub private security advisory](../../security/advisories/new) on
  this repository. This notifies maintainers without disclosing the
  details publicly.
- **Alternative:** email the maintainers directly (see repository owner
  contact on GitHub) with a clear subject line starting `[colonia security]`.

Please include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce, or a minimal proof-of-concept, if you have one.
- The affected version/commit.

Please **do not** open a public issue or PR that discloses an
unpatched vulnerability's details.

## What to expect

- **Acknowledgement:** within 3 business days of your report.
- **Initial assessment** (severity, whether it's accepted as a valid
  finding): within 7 business days.
- **Fix or mitigation timeline:** communicated once severity is assessed;
  critical issues (e.g. anything that could bypass scope/authorization
  checks or execute code against an out-of-scope target) are prioritized
  above all other work.
- **Credit:** with your permission, we will credit you in the release
  notes / changelog once a fix ships.

## Scope of this policy

In scope: this repository's source code, build/release tooling, CI/CD
configuration, and first-party dependencies we maintain.

Out of scope for this policy (but still important — see the project
README and `colonia-common`'s scope contract instead): misuse of colonia
to scan targets without authorization is not a "vulnerability in colonia"
and is not reportable here. colonia will never be configured by this
project to scan any domain the operator does not own or have explicit
written authorization to test.
