//! `colonia-validator`: turns `colonia-recon` output into candidate
//! findings (`colonia_common::validator_contract::Candidate`).
//!
//! **Scaffolding only.** This crate exists so the workspace layout is
//! settled; no validation logic (e.g. the takeover fingerprint database) is
//! implemented yet — that's a later milestone, not an oversight in this
//! one.
//!
//! # Contract reminder for whoever implements this next
//! Any function added here that touches the network (e.g. to confirm a
//! candidate live) MUST take `&colonia_common::scope::ScopeToken` as a
//! mandatory first argument and call
//! `colonia_common::scope::assert_in_scope` before doing any I/O. See
//! `crates/colonia-common/CONTRACT.md`.
