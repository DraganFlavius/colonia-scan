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

/// Percent-encode a query component (RFC 3986 unreserved set left as-is).
/// Shared by XSS/SSTI detectors and the prover so proof re-GETs use the
/// same request URI bytes the detector classified.
pub fn percent_encode_query_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
