# Contributing

`main` is a protected branch: nobody, including maintainers, pushes to it
directly. Every change lands exclusively through a pull request opened
against `main`, and that PR's CI run (`.github/workflows/ci.yml` —
formatting, clippy with warnings denied, the full test suite, `cargo
audit`, and `cargo deny check`) must be green before it is merged, with no
exceptions carved out for "just this once," urgent fixes, or small
changes. Run `just check` locally before pushing — it mirrors CI's fast
checks so problems are caught before a PR is even opened, not instead of
CI.
