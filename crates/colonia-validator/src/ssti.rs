//! Server-side template injection detector (Milestone 3).
//!
//! Injection-point param names come from
//! [`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`] — shared with
//! [`crate::reflected_xss`], not duplicated here. SSTI probe markers (safe
//! arithmetic only) stay module-local when the checker lands.

use crate::injection_params::COMMON_INJECTION_PARAM_NAMES;

/// Shared injection-point names for this mechanism (same list as XSS).
#[inline]
#[allow(dead_code)] // detector body lands in a later Milestone 3 prompt
pub(crate) fn injection_param_names() -> &'static [&'static str] {
    COMMON_INJECTION_PARAM_NAMES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_shared_injection_param_list() {
        assert_eq!(
            injection_param_names(),
            COMMON_INJECTION_PARAM_NAMES,
            "ssti must not fork its own param-name list"
        );
        assert_eq!(
            injection_param_names(),
            crate::reflected_xss::injection_param_names(),
            "ssti and reflected_xss must share one param-name list"
        );
    }
}
