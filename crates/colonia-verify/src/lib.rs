//! `colonia-verify`: independently re-verifies
//! `colonia_common::artifact::SignedArtifact` values produced by
//! `colonia-prover` — the "don't just trust the pipeline's own output"
//! check.
//!
//! **Scaffolding only.** This crate exists so the workspace layout is
//! settled; no verification CLI/logic beyond what
//! `colonia_common::artifact::SignedArtifact::verify` already provides is
//! implemented yet — that's a later milestone, not an oversight in this
//! one.
//!
//! # Contract reminder for whoever implements this next
//! Re-verification of an artifact's hash/signature does not require a
//! `ScopeToken` (it performs no network I/O against the original target).
//! If this crate grows a feature that *does* touch the network (e.g.
//! re-fetching live evidence to compare), that function MUST take
//! `&colonia_common::scope::ScopeToken` as a mandatory first argument and
//! call `colonia_common::scope::assert_in_scope` first. See
//! `crates/colonia-common/CONTRACT.md`.
