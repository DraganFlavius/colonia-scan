//! `colonia-common`: every type shared across the Colonia pipeline
//! (`colonia-recon`, `colonia-validator`, `colonia-prover`,
//! `colonia-verify`, `colonia-cli`) lives here. If a type crosses a crate
//! boundary anywhere in this workspace, it belongs in this crate — not
//! duplicated, with slight drift, in each consumer.
//!
//! See `CONTRACT.md` at the root of this crate for a plain-language
//! description of every public type. That file — not asking whoever wrote
//! this crate — is the intended first stop for "what does X mean" and "how
//! am I supposed to use this" questions.
//!
//! # The one invariant that matters most
//! [`scope::assert_in_scope`] is the central authorization guard for this
//! entire project. Every function anywhere in the workspace that makes a
//! network request MUST take `&scope::ScopeToken` as a mandatory (never
//! `Option`al) first parameter, and MUST call `assert_in_scope` on it before
//! doing any I/O. See the `scope` module docs for the full rationale and the
//! exact matching rules.
//!
//! Active exploitation (e.g. sqlmap for [`finding::VulnClass::SqlInjection`])
//! additionally requires
//! [`scope::assert_active_exploitation_authorized`] — a separate, signed
//! permission, not folded into `assert_in_scope`.

#![cfg_attr(test, allow(clippy::disallowed_methods))] // tests talk to local mock servers

pub mod artifact;
pub mod egress;
pub mod finding;
#[cfg(feature = "address-policy")]
pub mod guarded_net;
#[cfg(feature = "bounded-body")]
pub mod http_body;
pub mod net_policy;
#[cfg(feature = "openai-triage")]
pub mod openai_triage;
pub mod proof;
pub mod recon_contract;
pub mod scope;
pub mod sqlmap_contract;
pub mod timestamp;
pub mod triage_contract;
pub mod triage_eval;
pub mod trust;
pub mod validator_contract;

/// Internal serde helper for fixed-size byte arrays wider than 32 bytes.
/// Not part of the crate's public contract — see the module docs for why it
/// exists.
mod serde_support;
