//! `colonia-prover`: turns a `colonia_common::validator_contract::Candidate`
//! into a signed `colonia_common::artifact::SignedArtifact` by producing a
//! `colonia_common::proof::Proof` (e.g. `HttpReplayProof`).
//!
//! **Scaffolding only.** This crate exists so the workspace layout is
//! settled; no proving logic is implemented yet — that's a later milestone,
//! not an oversight in this one.
//!
//! # Contract reminder for whoever implements this next
//! Any function added here that reaches the network to gather proof (e.g.
//! replaying an HTTP request) MUST take
//! `&colonia_common::scope::ScopeToken` as a mandatory first argument and
//! call `colonia_common::scope::assert_in_scope` before doing any I/O. See
//! `crates/colonia-common/CONTRACT.md`. Do not implement `EvmForkProof`
//! here yet — it is explicitly a later milestone.
