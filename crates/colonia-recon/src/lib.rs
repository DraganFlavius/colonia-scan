//! `colonia-recon`: DNS/CNAME discovery for Colonia.
//!
//! **Scaffolding only.** This crate exists so the workspace layout is
//! settled; no resolution logic is implemented yet — that's a later
//! milestone, not an oversight in this one.
//!
//! # Contract reminder for whoever implements this next
//! Any function added here that resolves DNS for a caller-supplied host —
//! or otherwise touches the network — MUST take
//! `&colonia_common::scope::ScopeToken` as a mandatory first argument and
//! call `colonia_common::scope::assert_in_scope` before doing any I/O. See
//! `crates/colonia-common/CONTRACT.md` for the full rationale, and implement
//! `colonia_common::recon_contract::DnsResolve` rather than inventing a new
//! resolver trait.
