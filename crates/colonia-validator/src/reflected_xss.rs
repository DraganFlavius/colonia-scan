//! Reflected XSS detector (Milestone 3).
//!
//! Injection-point param names come from
//! [`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`] — shared with
//! [`crate::ssti`], not duplicated here. Probe markers for XSS stay
//! module-local when the checker lands.

use crate::injection_params::COMMON_INJECTION_PARAM_NAMES;

/// Shared injection-point names for this mechanism (same list as SSTI).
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
            "reflected_xss must not fork its own param-name list"
        );
        assert!(
            COMMON_INJECTION_PARAM_NAMES.contains(&"q")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"search")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"name")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"message")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"comment"),
            "shared list must cover the documented common injection points"
        );
    }
}
