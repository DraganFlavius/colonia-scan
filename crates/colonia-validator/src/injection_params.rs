//! Shared query-parameter names used as injection points by Milestone 3
//! reflected XSS and SSTI detectors.
//!
//! **One list.** [`crate::reflected_xss`] and [`crate::ssti`] both import
//! this constant — do not fork a second hand-maintained copy in either
//! module. Probe *markers* (HTML-hostile vs safe arithmetic) stay
//! mechanism-specific; only the param-name surface is shared.

/// Common reflection / template-injection query parameter names.
pub(crate) const COMMON_INJECTION_PARAM_NAMES: &[&str] =
    &["q", "search", "name", "message", "comment"];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!COMMON_INJECTION_PARAM_NAMES.is_empty());
