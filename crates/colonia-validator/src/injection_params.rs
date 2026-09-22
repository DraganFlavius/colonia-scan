//! Shared query-parameter names used as injection points by Milestone 3
//! reflected XSS, SSTI, and SQL-injection *candidate* detectors.
//!
//! **One list.** [`crate::reflected_xss`], [`crate::ssti`], and
//! [`crate::sql_injection`] all import this constant — do not fork a
//! second hand-maintained copy in any of those modules. Probe *markers*
//! / payloads stay mechanism-specific; only the param-name surface is
//! shared. (`id` is included for classic numeric/query-id sinks such as
//! the local `/product?id=` SQLi fixture.)

/// Common reflection / template / query-id injection parameter names.
pub(crate) const COMMON_INJECTION_PARAM_NAMES: &[&str] =
    &["q", "search", "name", "message", "comment", "id"];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!COMMON_INJECTION_PARAM_NAMES.is_empty());

/// Percent-encode a query component (RFC 3986 unreserved set left as-is).
/// Shared by XSS/SSTI/SQLi detectors and the prover so proof re-GETs use the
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
